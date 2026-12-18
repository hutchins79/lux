"""Web UI routes for Editable Networks/CIDRs, Discovery Inbox, Agent Enrollment, and Proxmox VE."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import quote_plus

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.db.models import AgentEnrollment, Credential, Host, Network, ProxmoxServer
from lux.runners.offboard import build_agent_uninstall_linux, build_agent_uninstall_windows
from lux.security.auth import generate_prefixed_token
from lux.transport.agent_hub import build_agent_install_linux, build_agent_install_windows
from lux.transport.discovery import expand_targets_with_meta, parse_cidr_list, scan_cidrs
from lux.transport.proxmox import ProxmoxClient
from lux.web.deps import (
    effective_public_url,
    get_runtime,
    record_audit,
    render_page,
    require_admin_or_redirect,
    require_csrf,
    require_role,
    sanitize_outbound_url,
)

router = APIRouter()


@router.get("/networks")
async def networks_page(request: Request, reveal: str = ""):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        branding = await load_branding(session, rt.settings)
        networks = (
            await session.execute(
                select(Network)
                .options(selectinload(Network.default_credential), selectinload(Network.jump_credential))
                .order_by(Network.name)
            )
        ).scalars().all()
        discovered = (
            await session.execute(
                select(Host).options(selectinload(Host.network)).where(Host.status == "discovered").order_by(Host.address)
            )
        ).scalars().all()
        credentials = (await session.execute(select(Credential).order_by(Credential.name))).scalars().all()
        enrollments = (
            await session.execute(select(AgentEnrollment).order_by(AgentEnrollment.created_at.desc()))
        ).scalars().all()
        proxmox_servers = (
            await session.execute(select(ProxmoxServer).options(selectinload(ProxmoxServer.credential)).order_by(ProxmoxServer.name))
        ).scalars().all()

        revealed = rt.one_time_secrets.pop(reveal, owner=auth) if reveal else None
        agent_install_win = ""
        agent_install_linux = ""
        agent_install_linux_nosudo = ""
        if revealed and revealed.get("kind") == "enrollment":
            pub_url = effective_public_url(request, rt.settings)
            dl_dir = rt.settings.downloads_dir
            agent_install_win = build_agent_install_windows(pub_url, revealed["token"], branding, downloads_dir=dl_dir)
            agent_install_linux = build_agent_install_linux(pub_url, revealed["token"], branding, use_sudo=True, downloads_dir=dl_dir)
            agent_install_linux_nosudo = build_agent_install_linux(pub_url, revealed["token"], branding, use_sudo=False, downloads_dir=dl_dir)

        available_binaries = sorted(
            [p.name for p in rt.settings.downloads_dir.glob("lux-agent*")]
            if rt.settings.downloads_dir.exists()
            else []
        )

        return await render_page(
            request,
            session,
            "networks.html",
            {
                "networks": networks,
                "discovered": discovered,
                "credentials": [c for c in credentials if c.kind in ("ssh_key", "ssh_password")],
                "proxmox_creds": [c for c in credentials if c.kind == "proxmox_token"],
                "enrollments": enrollments,
                "proxmox_servers": proxmox_servers,
                "revealed": revealed,
                "agent_install_win": agent_install_win,
                "agent_install_linux": agent_install_linux,
                "agent_install_linux_nosudo": agent_install_linux_nosudo,
                "available_binaries": available_binaries,
            },
            active_nav="networks",
            username=auth,
        )


@router.post("/networks/save")
async def save_network(
    request: Request,
    csrf_token: str = Form(...),
    network_id: str = Form(""),
    name: str = Form(...),
    description: str = Form(""),
    cidrs_text: str = Form(""),
    excluded_cidrs_text: str = Form(""),
    default_ssh_port: int = Form(22),
    default_credential_id: str = Form(""),
    jump_host: str = Form(""),
    jump_credential_id: str = Form(""),
    discovery_enabled: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    try:
        cidrs = parse_cidr_list(cidrs_text)
        excluded = parse_cidr_list(excluded_cidrs_text)
    except ValueError as exc:
        return RedirectResponse(url=f"/networks?err={quote_plus(f'Invalid CIDR: {exc}')}", status_code=303)

    async with rt.session_factory() as session:
        net = await session.get(Network, network_id) if network_id else None
        if net is None:
            net = Network(name=name.strip())
            session.add(net)
        net.name = name.strip()
        net.description = description.strip()
        net.cidrs = cidrs
        net.excluded_cidrs = excluded
        net.default_ssh_port = default_ssh_port or 22
        net.default_credential_id = default_credential_id or None
        net.jump_host = jump_host.strip() or None
        net.jump_credential_id = jump_credential_id or None
        net.discovery_enabled = discovery_enabled == "1"
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/networks?err={quote_plus(f'Failed to save network: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="network_saved", target=net.name, summary=f"CIDRs={cidrs}")
    return RedirectResponse(url=f"/networks?ok={quote_plus(f'Network {name.strip()} saved.')}", status_code=303)


@router.post("/networks/{network_id}/delete")
async def delete_network(request: Request, network_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        net = await session.get(Network, network_id)
        if net:
            await session.delete(net)
            await session.commit()
    return RedirectResponse(url=f"/networks?ok={quote_plus('Network deleted.')}", status_code=303)


@router.post("/networks/{network_id}/scan")
async def scan_network_now(request: Request, network_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        net = await session.get(Network, network_id)
        if not net or not net.cidrs:
            return RedirectResponse(url=f"/networks?err={quote_plus('Network has no CIDR ranges configured.')}", status_code=303)
        _, truncated = expand_targets_with_meta(net.cidrs, net.excluded_cidrs)
        endpoints = await scan_cidrs(net.cidrs, net.excluded_cidrs, port=net.default_ssh_port or 22)
        existing_rows = (
            await session.execute(select(Host.address, Host.hostname).where(Host.remote_instance_id.is_(None)))
        ).all()
        existing_addrs = {addr for addr, _ in existing_rows}
        existing_names = {hn.lower() for _, hn in existing_rows}
        added = 0
        for ep in endpoints:
            if ep.ip in existing_addrs:
                continue
            cand_name = ep.hostname
            if cand_name.lower() in existing_names:
                cand_name = f"{ep.hostname}-{ep.ip.replace('.', '-')}"
            if cand_name.lower() in existing_names:
                continue
            session.add(
                Host(
                    hostname=cand_name,
                    address=ep.ip,
                    ssh_port=ep.port,
                    os_family=ep.inferred_os,
                    ssh_banner=ep.ssh_banner[:256],
                    network_id=net.id,
                    status="discovered",
                    last_seen_at=datetime.now(UTC),
                )
            )
            existing_addrs.add(ep.ip)
            existing_names.add(cand_name.lower())
            added += 1
        net.last_scanned_at = datetime.now(UTC)
        await session.commit()
        await record_audit(
            session,
            actor=auth,
            action="network_scanned",
            target=net.name,
            summary=f"Found {len(endpoints)} open SSH endpoint(s), {added} new",
        )
    msg = f"Scan complete: {len(endpoints)} SSH hosts responded, {added} added to Inbox."
    if truncated:
        msg += " (CIDR range truncated at 1,024-address scan cap.)"
    return RedirectResponse(
        url=f"/networks?ok={quote_plus(msg)}",
        status_code=303,
    )


@router.post("/hosts/{host_id}/adopt")
async def adopt_discovered_host(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if host:
            host.status = "active"
            await session.commit()
    return RedirectResponse(url=f"/networks?ok={quote_plus('Host adopted into active fleet.')}", status_code=303)


@router.post("/hosts/{host_id}/ignore")
async def ignore_discovered_host(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if host:
            host.status = "ignored"
            await session.commit()
    return RedirectResponse(url=f"/networks?ok={quote_plus('Host ignored.')}", status_code=303)


@router.post("/agents/enrollments/create")
async def create_enrollment_token(
    request: Request,
    csrf_token: str = Form(...),
    label: str = Form(...),
    network_id: str = Form(""),
    default_tags: str = Form(""),
    max_uses: str = Form(""),
    expires_hours: str = Form("168"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    full_tok, prefix, tok_hash = generate_prefixed_token("lux_enr")
    exp_hrs = int(expires_hours.strip()) if expires_hours.strip().isdigit() else 0
    exp = datetime.now(UTC) + timedelta(hours=exp_hrs) if exp_hrs > 0 else None
    max_u_val = int(max_uses.strip()) if max_uses.strip().isdigit() else 0
    max_u = max_u_val if max_u_val > 0 else None
    async with rt.session_factory() as session:
        row = AgentEnrollment(
            label=label.strip(),
            token_prefix=prefix,
            token_hash=tok_hash,
            network_id=network_id or None,
            default_tags=[t.strip() for t in default_tags.split(",") if t.strip()],
            max_uses=max_u,
            expires_at=exp,
            is_active=True,
        )
        session.add(row)
        await session.flush()
        row.encrypted_token = rt.vault.encrypt_json({"token": full_tok}, aad=f"agent_enrollment:{row.id}")
        await session.commit()
        await record_audit(session, actor=auth, action="agent_enrollment_created", target=label.strip())

    reveal_key = rt.one_time_secrets.put({"kind": "enrollment", "label": label.strip(), "token": full_tok}, owner=auth)
    return RedirectResponse(
        url=f"/settings?tab=credentials&reveal={reveal_key}&ok={quote_plus('Agent enrollment token created.')}",
        status_code=303,
    )


@router.get("/agents/enrollments/{enrollment_id}/commands")
async def get_enrollment_commands(request: Request, enrollment_id: str):
    """Decrypt a stored active enrollment token and return copyable Windows & Linux installer commands."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"error": "Authentication required."}, status_code=401)
    require_role(request, ("admin",))
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        row = await session.get(AgentEnrollment, enrollment_id)
        if not row:
            return JSONResponse({"error": "Enrollment token not found."}, status_code=404)
        if not row.is_active:
            return JSONResponse({"error": "Enrollment token has been revoked."}, status_code=400)
        if not row.encrypted_token:
            return JSONResponse(
                {"error": "This token was created before command reveal support. Generate a new token to re-view commands."},
                status_code=400,
            )
        try:
            payload = rt.vault.decrypt_json(row.encrypted_token, aad=f"agent_enrollment:{row.id}")
            raw_token = str(payload["token"])
        except Exception:
            return JSONResponse({"error": "Could not decrypt stored enrollment token."}, status_code=500)
        branding = await load_branding(session, rt.settings)
        pub_url = effective_public_url(request, rt.settings)
        dl_dir = rt.settings.downloads_dir
        win_cmd = build_agent_install_windows(pub_url, raw_token, branding, downloads_dir=dl_dir)
        linux_cmd = build_agent_install_linux(pub_url, raw_token, branding, use_sudo=True, downloads_dir=dl_dir)
        linux_cmd_nosudo = build_agent_install_linux(pub_url, raw_token, branding, use_sudo=False, downloads_dir=dl_dir)
        return JSONResponse(
            {
                "id": row.id,
                "label": row.label,
                "token_prefix": row.token_prefix,
                "expires_at": row.expires_at.strftime("%Y-%m-%d %H:%M UTC") if row.expires_at else "Never",
                "win_cmd": win_cmd,
                "linux_cmd": linux_cmd,
                "linux_cmd_nosudo": linux_cmd_nosudo,
                "win_uninstall": build_agent_uninstall_windows(branding.agent_service_name),
                "linux_uninstall": build_agent_uninstall_linux(branding.agent_service_name, use_sudo=True),
                "linux_uninstall_nosudo": build_agent_uninstall_linux(branding.agent_service_name, use_sudo=False),
            }
        )


@router.post("/agents/enrollments/{enrollment_id}/rotate")
async def rotate_enrollment_token(request: Request, enrollment_id: str, csrf_token: str = Form(...)):
    """Rotate an active enrollment token's secret so its install commands can be revealed anytime (existing enrolled hosts are unaffected)."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    full_tok, prefix, tok_hash = generate_prefixed_token("lux_enr")
    async with rt.session_factory() as session:
        row = await session.get(AgentEnrollment, enrollment_id)
        if not row or not row.is_active:
            return RedirectResponse(
                url=f"/settings?tab=credentials&err={quote_plus('Enrollment token not found or already revoked.')}",
                status_code=303,
            )
        row.token_prefix = prefix
        row.token_hash = tok_hash
        row.encrypted_token = rt.vault.encrypt_json({"token": full_tok}, aad=f"agent_enrollment:{row.id}")
        label = row.label
        await session.commit()
        await record_audit(session, actor=auth, action="agent_enrollment_rotated", target=label)

    reveal_key = rt.one_time_secrets.put({"kind": "enrollment", "label": label, "token": full_tok}, owner=auth)
    return RedirectResponse(
        url=f"/settings?tab=credentials&reveal={reveal_key}&ok={quote_plus('Enrollment token rotated — Show Commands is now enabled for this token.')}",
        status_code=303,
    )


@router.post("/agents/enrollments/{enrollment_id}/revoke")
async def revoke_enrollment_token(request: Request, enrollment_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(AgentEnrollment, enrollment_id)
        if row:
            label = row.label
            row.is_active = False
            row.encrypted_token = None
            await session.commit()
            await record_audit(session, actor=auth, action="agent_enrollment_revoked", target=label)
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus('Enrollment token revoked.')}", status_code=303)


@router.post("/agents/enrollments/{enrollment_id}/delete")
async def delete_enrollment_token(request: Request, enrollment_id: str, csrf_token: str = Form(...)):
    """Permanently delete a revoked compiled agent enrollment token from the list."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(AgentEnrollment, enrollment_id)
        if not row:
            return RedirectResponse(
                url=f"/settings?tab=credentials&err={quote_plus('Enrollment token not found.')}",
                status_code=303,
            )
        if row.is_active:
            return RedirectResponse(
                url=f"/settings?tab=credentials&err={quote_plus('Revoke the enrollment token before removing it.')}",
                status_code=303,
            )
        label = row.label
        await session.delete(row)
        await session.commit()
        await record_audit(session, actor=auth, action="agent_enrollment_deleted", target=label)
    return RedirectResponse(
        url=f"/settings?tab=credentials&ok={quote_plus(f'Revoked enrollment token {label} removed.')}",
        status_code=303,
    )


@router.post("/proxmox/add")
async def add_proxmox_server(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    api_url: str = Form(...),
    credential_id: str = Form(...),
    verify_tls: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        clean_api_url = sanitize_outbound_url(api_url)
    except ValueError as exc:
        return RedirectResponse(url=f"/networks?err={quote_plus(f'Proxmox API URL: {exc}')}", status_code=303)
    async with rt.session_factory() as session:
        session.add(
            ProxmoxServer(
                name=name.strip(),
                api_url=clean_api_url,
                credential_id=credential_id or None,
                verify_tls=verify_tls == "1",
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/networks?err={quote_plus(f'Could not add Proxmox server: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="proxmox_added", target=name.strip())
    return RedirectResponse(url=f"/networks?ok={quote_plus('Proxmox VE server saved.')}", status_code=303)


@router.post("/proxmox/{server_id}/sync")
async def sync_proxmox_vms(request: Request, server_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        srv = await session.get(ProxmoxServer, server_id)
        cred = await session.get(Credential, srv.credential_id) if srv and srv.credential_id else None
        if not srv or not cred:
            return RedirectResponse(url=f"/networks?err={quote_plus('Proxmox credential missing.')}", status_code=303)
        sec = rt.vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        client = ProxmoxClient(srv.api_url, sec["api_token"], verify_tls=srv.verify_tls)
        try:
            vms = await client.list_vms()
            linked = 0
            local_hosts = (
                await session.execute(select(Host).where(Host.remote_instance_id.is_(None)))
            ).scalars().all()
            by_name = {h.hostname.lower(): h for h in local_hosts}
            by_ip = {h.address: h for h in local_hosts}

            for vm in vms:
                match = by_name.get(vm.name.lower()) or (by_ip.get(vm.ip_address) if vm.ip_address else None)
                if match:
                    match.proxmox_server_id = srv.id
                    match.proxmox_node = vm.node
                    match.proxmox_vmid = vm.vmid
                    linked += 1
            srv.last_synced_at = datetime.now(UTC)
            srv.last_error = None
            await session.commit()
            return RedirectResponse(
                url=f"/networks?ok={quote_plus(f'Proxmox synced: {len(vms)} VMs found, {linked} linked to hosts.')}",
                status_code=303,
            )
        except Exception as exc:
            srv.last_error = str(exc)[:400]
            await session.commit()
            return RedirectResponse(url=f"/networks?err={quote_plus(f'Proxmox sync failed: {exc}')}", status_code=303)


@router.post("/proxmox/{server_id}/delete")
async def delete_proxmox_server(request: Request, server_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        srv = await session.get(ProxmoxServer, server_id)
        if srv:
            await session.delete(srv)
            await session.commit()
    return RedirectResponse(url=f"/networks?ok={quote_plus('Proxmox server removed.')}", status_code=303)
