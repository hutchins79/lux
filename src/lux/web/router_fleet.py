"""Core Web UI routes: Auth, Fleet Matrix Dashboard, Host Detail, Software Search, Branding & Downloads."""

from __future__ import annotations

import csv
import io
from urllib.parse import quote_plus

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.db.models import (
    AppSetting,
    Credential,
    Host,
    HostRunResult,
    InstalledSoftware,
    InventorySnapshot,
    JobTemplate,
    Network,
    ProxmoxServer,
)
from lux.security.auth import verify_password
from lux.transport.proxmox import ProxmoxClient
from lux.web.deps import (
    get_current_admin,
    get_runtime,
    record_audit,
    render_page,
    require_admin_or_redirect,
    require_csrf,
)

router = APIRouter()


@router.get("/login")
async def login_page(request: Request):
    if get_current_admin(request):
        return RedirectResponse(url="/", status_code=303)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        branding = await load_branding(session, rt.settings)
        return await render_page(
            request,
            session,
            "login.html",
            {"branding": branding, "error": request.query_params.get("err", "")},
            active_nav="",
            username="",
        )


@router.post("/login")
async def login_submit(request: Request, password: str = Form(...)):
    rt = get_runtime(request)
    client_ip = request.client.host if request.client else "unknown"
    wait_sec = rt.rate_limiter.check_retry_after(client_ip)
    if wait_sec > 0:
        return RedirectResponse(
            url=f"/login?err={quote_plus(f'Too many attempts. Try again in {wait_sec}s.')}",
            status_code=303,
        )

    async with rt.session_factory() as session:
        row = await session.get(AppSetting, "admin_password_hash")
        valid = bool(row and verify_password(row.value, password))
        if not valid:
            lock = rt.rate_limiter.record_failure(client_ip)
            await record_audit(session, actor=client_ip, action="login_failed", status="denied")
            msg = f"Invalid password. Locked for {lock}s." if lock else "Invalid password."
            return RedirectResponse(url=f"/login?err={quote_plus(msg)}", status_code=303)

        rt.rate_limiter.record_success(client_ip)
        await record_audit(session, actor="admin", action="login_succeeded")

    cookie = rt.signer.create_session_cookie("admin")
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        "lux_session",
        cookie,
        httponly=True,
        samesite="lax",
        max_age=86400 * 7,
    )
    return resp


@router.post("/logout")
async def logout(request: Request, csrf_token: str = Form(default="")):
    user = get_current_admin(request)
    if user:
        require_csrf(request, csrf_token, user)
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie("lux_session")
    return resp


@router.get("/favicon.ico")
async def serve_favicon(request: Request):
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        branding = await load_branding(session, rt.settings)
        if branding.favicon_file:
            custom = (rt.settings.branding_dir / branding.favicon_file).resolve()
            if custom.is_file():
                return FileResponse(custom)
    from lux.web.deps import STATIC_DIR

    return FileResponse(STATIC_DIR / "branding" / "favicon.ico", media_type="image/x-icon")


@router.get("/branding/assets/{filename}")
async def serve_branding_asset(filename: str, request: Request):
    rt = get_runtime(request)
    safe_name = filename.replace("\\", "/").split("/")[-1]
    target = (rt.settings.branding_dir / safe_name).resolve()
    if not target.is_file() or not target.is_relative_to(rt.settings.branding_dir.resolve()):
        raise HTTPException(status_code=404, detail="Branding asset not found.")
    headers = {}
    if target.suffix.lower() == ".svg":
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return FileResponse(target, headers=headers)


@router.get("/downloads/{filename}")
async def download_compiled_agent(filename: str, request: Request):
    rt = get_runtime(request)
    safe_name = filename.replace("\\", "/").split("/")[-1]
    target = (rt.settings.downloads_dir / safe_name).resolve()
    if not target.is_file() or not target.is_relative_to(rt.settings.downloads_dir.resolve()):
        raise HTTPException(
            status_code=404,
            detail="Agent binary not built in downloads/. Build via Docker or `go build` in agent/.",
        )
    return FileResponse(target, filename=safe_name)


@router.get("/")
async def fleet_dashboard(
    request: Request,
    instance: str = "all",
    os_filter: str = "all",
    q: str = "",
    attention: str = "",
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        stmt = (
            select(Host)
            .options(
                selectinload(Host.facts),
                selectinload(Host.network),
                selectinload(Host.remote_instance),
                selectinload(Host.credential),
            )
            .where(Host.status.in_(("active", "offline")))
            .order_by(Host.hostname)
        )
        all_hosts = (await session.execute(stmt)).scalars().all()
        networks = (await session.execute(select(Network).order_by(Network.name))).scalars().all()
        credentials = (
            await session.execute(
                select(Credential).where(Credential.kind.in_(("ssh_key", "ssh_password"))).order_by(Credential.name)
            )
        ).scalars().all()
        proxmox_servers = (await session.execute(select(ProxmoxServer).order_by(ProxmoxServer.name))).scalars().all()

        # Global KPIs across all visible hosts (local + federated)
        kpis = {
            "total": len(all_hosts),
            "windows": sum(1 for h in all_hosts if h.os_family == "windows"),
            "linux": sum(1 for h in all_hosts if h.os_family == "linux"),
            "pending_hosts": sum(1 for h in all_hosts if h.pending_updates_count > 0),
            "pending_total": sum(h.pending_updates_count for h in all_hosts),
            "reboot_required": sum(1 for h in all_hosts if h.reboot_required),
            "agents_online": sum(1 for h in all_hosts if h.agent_online),
        }

        # Apply UI filters
        filtered = list(all_hosts)
        if instance == "local":
            filtered = [h for h in filtered if h.remote_instance_id is None]
        elif instance != "all":
            filtered = [h for h in filtered if h.remote_instance and h.remote_instance.slug == instance]

        if os_filter in ("windows", "linux"):
            filtered = [h for h in filtered if h.os_family == os_filter]

        if attention == "1":
            filtered = [
                h
                for h in filtered
                if h.pending_updates_count > 0
                or h.reboot_required
                or h.status == "offline"
                or (h.disk_max_used_pct is not None and h.disk_max_used_pct >= 85)
                or any(f.status in ("warning", "drift", "error") for f in h.facts)
            ]

        if q.strip():
            needle = q.strip().lower()
            filtered = [
                h
                for h in filtered
                if needle in h.hostname.lower()
                or needle in h.address.lower()
                or needle in (h.os_version_summary or "").lower()
                or any(needle in t.lower() for t in (h.tags or []))
                or any(needle in (f.summary_badge or "").lower() for f in h.facts)
            ]

        return await render_page(
            request,
            session,
            "fleet.html",
            {
                "hosts": filtered,
                "kpis": kpis,
                "networks": networks,
                "credentials": credentials,
                "proxmox_servers": proxmox_servers,
                "filter_instance": instance,
                "filter_os": os_filter,
                "filter_q": q,
                "filter_attention": attention,
            },
            active_nav="fleet",
            username=auth,
        )


@router.post("/hosts/add")
async def add_host(
    request: Request,
    csrf_token: str = Form(...),
    hostname: str = Form(...),
    address: str = Form(...),
    ssh_port: int = Form(22),
    os_family: str = Form("windows"),
    transport_mode: str = Form("ssh"),
    network_id: str = Form(""),
    credential_id: str = Form(""),
    proxmox_server_id: str = Form(""),
    proxmox_node: str = Form(""),
    proxmox_vmid: str = Form(""),
    tags: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        host = Host(
            hostname=hostname.strip(),
            address=address.strip(),
            ssh_port=ssh_port or 22,
            os_family=os_family if os_family in ("windows", "linux") else "unknown",
            transport_mode=transport_mode if transport_mode in ("ssh", "agent", "hybrid") else "ssh",
            network_id=network_id or None,
            credential_id=credential_id or None,
            proxmox_server_id=proxmox_server_id or None,
            proxmox_node=proxmox_node.strip() or None,
            proxmox_vmid=int(proxmox_vmid) if proxmox_vmid.strip().isdigit() else None,
            tags=tag_list,
            status="active",
        )
        session.add(host)
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/?err={quote_plus(f'Could not add host: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="host_added", target=host.hostname)
    return RedirectResponse(url=f"/?ok={quote_plus(f'Host {hostname.strip()} added.')}", status_code=303)


@router.get("/hosts/{host_id}")
async def host_detail(request: Request, host_id: str, sw_q: str = ""):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        host = (
            await session.execute(
                select(Host)
                .options(
                    selectinload(Host.facts),
                    selectinload(Host.network),
                    selectinload(Host.credential),
                    selectinload(Host.proxmox_server),
                    selectinload(Host.remote_instance),
                )
                .where(Host.id == host_id)
            )
        ).scalar_one_or_none()
        if not host:
            raise HTTPException(status_code=404, detail="Host not found.")

        latest_snap = (
            await session.execute(
                select(InventorySnapshot)
                .where(InventorySnapshot.host_id == host.id)
                .order_by(InventorySnapshot.collected_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        sw_query = select(InstalledSoftware).where(InstalledSoftware.host_id == host.id)
        if sw_q.strip():
            sw_query = sw_query.where(InstalledSoftware.name.ilike(f"%{sw_q.strip()}%"))
        software = (await session.execute(sw_query.order_by(InstalledSoftware.name).limit(300))).scalars().all()

        recent_results = (
            await session.execute(
                select(HostRunResult)
                .options(selectinload(HostRunResult.job_run))
                .where(HostRunResult.host_id == host.id)
                .order_by(HostRunResult.started_at.desc())
                .limit(20)
            )
        ).scalars().all()

        networks = (await session.execute(select(Network).order_by(Network.name))).scalars().all()
        credentials = (
            await session.execute(
                select(Credential).where(Credential.kind.in_(("ssh_key", "ssh_password"))).order_by(Credential.name)
            )
        ).scalars().all()
        proxmox_servers = (await session.execute(select(ProxmoxServer).order_by(ProxmoxServer.name))).scalars().all()
        templates_list = (await session.execute(select(JobTemplate).order_by(JobTemplate.name))).scalars().all()

        return await render_page(
            request,
            session,
            "host_detail.html",
            {
                "host": host,
                "snapshot": latest_snap,
                "software": software,
                "sw_q": sw_q,
                "recent_results": recent_results,
                "networks": networks,
                "credentials": credentials,
                "proxmox_servers": proxmox_servers,
                "job_templates": templates_list,
                "breakglass_output": request.query_params.get("bg_out", ""),
            },
            active_nav="fleet",
            username=auth,
        )


@router.post("/hosts/{host_id}/edit")
async def edit_host(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    address: str = Form(...),
    ssh_port: int = Form(22),
    os_family: str = Form("windows"),
    transport_mode: str = Form("ssh"),
    network_id: str = Form(""),
    credential_id: str = Form(""),
    proxmox_server_id: str = Form(""),
    proxmox_node: str = Form(""),
    proxmox_vmid: str = Form(""),
    tags: str = Form(""),
    notes: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host:
            raise HTTPException(status_code=404, detail="Host not found.")
        host.address = address.strip()
        host.ssh_port = ssh_port or 22
        host.os_family = os_family if os_family in ("windows", "linux") else host.os_family
        host.transport_mode = transport_mode if transport_mode in ("ssh", "agent", "hybrid") else host.transport_mode
        host.network_id = network_id or None
        host.credential_id = credential_id or None
        host.proxmox_server_id = proxmox_server_id or None
        host.proxmox_node = proxmox_node.strip() or None
        host.proxmox_vmid = int(proxmox_vmid) if proxmox_vmid.strip().isdigit() else None
        host.tags = [t.strip() for t in tags.split(",") if t.strip()]
        host.notes = notes.strip()
        await session.commit()
        await record_audit(session, actor=auth, action="host_updated", target=host.hostname)
    return RedirectResponse(url=f"/hosts/{host_id}?ok={quote_plus('Host settings saved.')}", status_code=303)


@router.post("/hosts/{host_id}/repin-key")
async def repin_host_key(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if host:
            host.ssh_host_key = None
            await session.commit()
            await record_audit(session, actor=auth, action="ssh_key_unpinned", target=host.hostname)
    return RedirectResponse(
        url=f"/hosts/{host_id}?ok={quote_plus('Pinned SSH host key cleared; next connect will TOFU-pin.')}",
        status_code=303,
    )


@router.post("/hosts/{host_id}/scan")
async def trigger_host_scan(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id], job_type="inventory", job_name="Inventory Scan", triggered_by=auth
        )
    except ValueError as exc:
        return RedirectResponse(url=f"/?err={quote_plus(str(exc))}", status_code=303)
    return RedirectResponse(url=f"/runs/{run_id}", status_code=303)


@router.post("/hosts/{host_id}/update")
async def trigger_host_update(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    snapshot_before_run: str = Form(""),
    reboot_policy: str = Form("never"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="os_update",
            job_name="OS Patch Update",
            config={"uso_refresh": True, "reboot_policy": reboot_policy},
            triggered_by=auth,
            snapshot_before_run=snapshot_before_run == "1",
        )
    except ValueError as exc:
        return RedirectResponse(url=f"/?err={quote_plus(str(exc))}", status_code=303)
    return RedirectResponse(url=f"/runs/{run_id}", status_code=303)


@router.post("/hosts/{host_id}/breakglass")
async def proxmox_breakglass(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    action: str = Form(...),
    custom_command: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or not host.proxmox_server_id or not host.proxmox_node or not host.proxmox_vmid:
            return RedirectResponse(
                url=f"/hosts/{host_id}?err={quote_plus('Host is not mapped to a Proxmox VM.')}",
                status_code=303,
            )
        pve = await session.get(ProxmoxServer, host.proxmox_server_id)
        cred = await session.get(Credential, pve.credential_id) if pve and pve.credential_id else None
        if not pve or not cred:
            return RedirectResponse(
                url=f"/hosts/{host_id}?err={quote_plus('Proxmox API token missing.')}",
                status_code=303,
            )
        sec = rt.vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        client = ProxmoxClient(pve.api_url, sec["api_token"], verify_tls=pve.verify_tls)

        if action == "restart_sshd":
            if host.os_family == "windows":
                cmd, args = "powershell.exe", ["-NoProfile", "-Command", "Restart-Service sshd -Force; (Get-Service sshd).Status"]
            else:
                cmd, args = "/bin/sh", ["-c", "systemctl restart ssh || systemctl restart sshd; systemctl is-active ssh || systemctl is-active sshd"]
        elif action == "allow_ssh_fw":
            if host.os_family == "windows":
                cmd, args = "powershell.exe", ["-NoProfile", "-Command", "New-NetFirewallRule -Name 'Lux-BreakGlass-SSH' -DisplayName 'OpenSSH TCP 22' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -ErrorAction SilentlyContinue; Write-Output 'Firewall rule ensured.'"]
            else:
                cmd, args = "/bin/sh", ["-c", "ufw allow 22/tcp 2>/dev/null || firewall-cmd --add-service=ssh --permanent && firewall-cmd --reload 2>/dev/null || true"]
        elif action == "net_info":
            if host.os_family == "windows":
                cmd, args = "ipconfig.exe", ["/all"]
            else:
                cmd, args = "/bin/sh", ["-c", "ip -br addr"]
        elif action == "custom" and custom_command.strip():
            if host.os_family == "windows":
                cmd, args = "powershell.exe", ["-NoProfile", "-Command", custom_command.strip()]
            else:
                cmd, args = "/bin/sh", ["-c", custom_command.strip()]
        else:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus('Invalid break-glass action.')}", status_code=303)

        try:
            res = await client.guest_exec(host.proxmox_node, int(host.proxmox_vmid), cmd, args)
            out_txt = f"exit={res['exitcode']}\n{res['stdout']}\n{res['stderr']}".strip()[:1500]
            await record_audit(
                session,
                actor=auth,
                action="proxmox_breakglass",
                target=host.hostname,
                summary=f"action={action} exit={res['exitcode']}",
            )
            return RedirectResponse(
                url=f"/hosts/{host_id}?ok={quote_plus('Guest-exec completed.')}&bg_out={quote_plus(out_txt)}",
                status_code=303,
            )
        except Exception as exc:
            return RedirectResponse(
                url=f"/hosts/{host_id}?err={quote_plus(f'Guest-exec failed: {exc}')}",
                status_code=303,
            )


@router.post("/hosts/{host_id}/delete")
async def delete_host(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if host:
            name = host.hostname
            await session.delete(host)
            await session.commit()
            await record_audit(session, actor=auth, action="host_deleted", target=name)
    return RedirectResponse(url=f"/?ok={quote_plus('Host removed.')}", status_code=303)


@router.get("/software")
async def global_software_search(request: Request, q: str = ""):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        stmt = (
            select(InstalledSoftware, Host)
            .join(Host, Host.id == InstalledSoftware.host_id)
            .options(selectinload(Host.remote_instance))
        )
        if q.strip():
            stmt = stmt.where(
                InstalledSoftware.name.ilike(f"%{q.strip()}%")
                | InstalledSoftware.publisher.ilike(f"%{q.strip()}%")
                | InstalledSoftware.version.ilike(f"%{q.strip()}%")
            )
        rows = (await session.execute(stmt.order_by(InstalledSoftware.name, Host.hostname).limit(400))).all()
        return await render_page(
            request,
            session,
            "software.html",
            {"rows": rows, "q": q},
            active_nav="software",
            username=auth,
        )


@router.get("/software/export.csv")
async def export_software_csv(request: Request, q: str = ""):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        stmt = (
            select(InstalledSoftware, Host)
            .join(Host, Host.id == InstalledSoftware.host_id)
            .options(selectinload(Host.remote_instance))
        )
        if q.strip():
            stmt = stmt.where(InstalledSoftware.name.ilike(f"%{q.strip()}%"))
        rows = (await session.execute(stmt.order_by(InstalledSoftware.name, Host.hostname).limit(5000))).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Instance", "Hostname", "OS", "Software", "Version", "Publisher"])
    for sw, host in rows:
        inst_name = host.remote_instance.name if host.remote_instance else "Local"
        writer.writerow([inst_name, host.hostname, host.os_family, sw.name, sw.version, sw.publisher])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=fleet-software.csv"},
    )
