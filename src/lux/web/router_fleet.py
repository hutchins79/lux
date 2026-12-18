"""Core Web UI routes: Auth, Fleet Matrix Dashboard, Host Detail, Software Search, Branding & Downloads."""

from __future__ import annotations

import csv
import io
import json
import re
import socket
from datetime import UTC, datetime
from urllib.parse import quote_plus, urlparse

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.collectors.diff import compute_host_change_history
from lux.db.models import (
    AppSetting,
    Credential,
    FleetMetricSample,
    Host,
    HostFact,
    HostRunResult,
    InstalledSoftware,
    InventorySnapshot,
    JobRun,
    JobTemplate,
    Network,
    ProxmoxServer,
    Schedule,
    User,
)
from lux.runners.maintenance import SAFE_STACK_NAME_RE
from lux.runners.offboard import (
    build_linux_offboard_command,
    build_windows_offboard_command,
    is_protected_user,
)
from lux.security.auth import hash_password, verify_password_constant_time
from lux.transport.proxmox import ProxmoxClient, validate_proxmox_node
from lux.transport.ssh_client import resolve_host_credential
from lux.transport.wol import send_wake_on_lan
from lux.web.deps import (
    SERVER_TYPE_LABELS,
    get_current_admin,
    get_current_role,
    get_runtime,
    record_audit,
    render_page,
    require_admin_or_redirect,
    require_csrf,
    require_role,
)

_SAFE_SERVICE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$")
_SAFE_CONTAINER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_GENERIC_LOOPBACK_HOSTS = {"", "localhost", "127.0.0.1", "::1", "0.0.0.0", "testserver", "test"}

ASSET_COLUMNS: list[dict[str, str]] = [
    # Core fields (default visible at the top of the picker)
    {"key": "site", "label": "Site / Transport", "group": "core", "sort_key": "", "default_order": "asc"},
    {"key": "os", "label": "OS & Build", "group": "core", "sort_key": "os", "default_order": "asc"},
    {"key": "updates", "label": "Updates", "group": "core", "sort_key": "updates", "default_order": "desc"},
    {"key": "facts", "label": "Facts & Apps", "group": "core", "sort_key": "", "default_order": "asc"},
    {"key": "disk", "label": "Disk", "group": "core", "sort_key": "disk", "default_order": "desc"},
    # All additional fields (opt-in, reorderable anywhere)
    {"key": "ip", "label": "IP Address", "group": "all", "sort_key": "ip", "default_order": "asc"},
    {"key": "server_type", "label": "Server Type", "group": "all", "sort_key": "server_type", "default_order": "asc"},
    {"key": "status", "label": "Status", "group": "all", "sort_key": "status", "default_order": "asc"},
    {"key": "uptime", "label": "Uptime", "group": "all", "sort_key": "uptime", "default_order": "desc"},
    {"key": "tags", "label": "Tags", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "network", "label": "Network / Site", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "transport", "label": "Transport", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "credential", "label": "Credential", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "domain", "label": "Domain / Workgroup", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "owner", "label": "Owner", "group": "all", "sort_key": "owner", "default_order": "asc"},
    {"key": "location", "label": "Location", "group": "all", "sort_key": "location", "default_order": "asc"},
    {"key": "asset_tag", "label": "Asset Tag", "group": "all", "sort_key": "asset_tag", "default_order": "asc"},
    {"key": "hardware", "label": "Manufacturer & Model", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "serial", "label": "Serial Number", "group": "all", "sort_key": "serial", "default_order": "asc"},
    {"key": "bios", "label": "BIOS Version", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "mac", "label": "MAC Address", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "last_user", "label": "Last User", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "purchase_date", "label": "Purchase Date", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "warranty", "label": "Warranty Expires", "group": "all", "sort_key": "warranty", "default_order": "asc"},
    {"key": "agent_version", "label": "Agent Version", "group": "all", "sort_key": "", "default_order": "asc"},
    {"key": "last_seen", "label": "Last Seen", "group": "all", "sort_key": "last_seen", "default_order": "desc"},
    {"key": "notes", "label": "Notes", "group": "all", "sort_key": "", "default_order": "asc"},
]
ASSET_COLUMN_MAP: dict[str, dict[str, str]] = {c["key"]: c for c in ASSET_COLUMNS}
DEFAULT_ASSET_COLUMNS: list[str] = [c["key"] for c in ASSET_COLUMNS if c["group"] == "core"]


async def _load_user_asset_columns(session, username: str) -> list[dict[str, str]]:
    """Load the user's ordered Asset Inventory column layout (falling back to Core defaults)."""
    row = await session.get(AppSetting, f"ui_asset_columns:{username}")
    keys: list[str] = []
    if row and row.value:
        try:
            raw = json.loads(row.value)
            if isinstance(raw, list):
                seen: set[str] = set()
                for item in raw:
                    k = str(item).strip()
                    if k in ASSET_COLUMN_MAP and k not in seen:
                        keys.append(k)
                        seen.add(k)
        except Exception:
            keys = []
    if not keys:
        keys = list(DEFAULT_ASSET_COLUMNS)
    return [ASSET_COLUMN_MAP[k] for k in keys]


_LOCAL_SELF_CACHE: tuple[set[str], set[str]] | None = None


def _csv_safe(value: object) -> object:
    """Neutralize Excel/Sheets CSV formula injection on string cells starting with formula triggers."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _safe_next_url(raw: str, default: str) -> str:
    """Validate a local relative redirect URL, rejecting protocol-relative, backslash, and control-char tricks."""
    dest = (raw or "").strip()
    if not dest or any(c in dest for c in ("\r", "\n", "\x00")):
        return default
    if not dest.startswith("/") or dest.startswith(("//", "/\\")):
        return default
    if urlparse(dest).netloc:
        return default
    return dest


def _get_self_identifiers(request: Request, public_url: str) -> tuple[set[str], set[str]]:
    """Collect IP addresses and hostnames identifying the server hosting Lux itself (cached local lookup)."""
    global _LOCAL_SELF_CACHE
    if _LOCAL_SELF_CACHE is None:
        loc_addrs: set[str] = set()
        loc_names: set[str] = set()
        try:
            local_hn = socket.gethostname().strip().lower()
            if local_hn and local_hn not in _GENERIC_LOOPBACK_HOSTS:
                loc_names.add(local_hn)
                short_hn = local_hn.split(".", 1)[0]
                if short_hn and short_hn not in _GENERIC_LOOPBACK_HOSTS:
                    loc_names.add(short_hn)
                for info in socket.getaddrinfo(local_hn, None):
                    ip = str(info[4][0]).strip().lower()
                    if ip and ip not in _GENERIC_LOOPBACK_HOSTS and not ip.startswith("127."):
                        loc_addrs.add(ip)
        except Exception:
            pass
        _LOCAL_SELF_CACHE = (loc_addrs, loc_names)

    addrs: set[str] = set(_LOCAL_SELF_CACHE[0])
    names: set[str] = set(_LOCAL_SELF_CACHE[1])

    for raw_url in (public_url or "", str(request.url)):
        try:
            hn = (urlparse(raw_url).hostname or "").strip().lower()
        except Exception:
            hn = ""
        if hn and hn not in _GENERIC_LOOPBACK_HOSTS:
            addrs.add(hn)
            names.add(hn)

    return addrs, names


def _is_self_lux_host(host: Host, self_addrs: set[str], self_names: set[str]) -> bool:
    """Return True if this local Host record represents the machine running Lux itself."""
    if host.remote_instance_id is not None:
        return False
    addr = (host.address or "").strip().lower()
    if addr and addr in self_addrs:
        return True
    for ip in (host.ip_addresses or []):
        if str(ip).strip().lower() in self_addrs:
            return True
    hn = (host.hostname or "").strip().lower()
    if hn and hn in self_names:
        return True
    # Detect Docker host running the Lux container itself (even behind reverse proxy or NAT)
    for fact in (host.facts or []):
        if fact.probe_slug == "docker" and isinstance(fact.data, dict):
            for c in fact.data.get("containers") or []:
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name") or "").strip().lower()
                cimg = str(c.get("image") or "").strip().lower()
                cstate = str(c.get("state") or "").strip().lower()
                if cstate == "running" and (cname == "lux" or "hutchins79/lux" in cimg):
                    return True
    return False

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
async def login_submit(request: Request, password: str = Form(...), username: str = Form("admin")):
    rt = get_runtime(request)
    client_ip = request.client.host if request.client else "unknown"
    uname = (username or "admin").strip() or "admin"
    wait_sec = rt.rate_limiter.check_retry_after(client_ip, uname)
    if wait_sec > 0:
        return RedirectResponse(
            url=f"/login?err={quote_plus(f'Too many attempts. Try again in {wait_sec}s.')}",
            status_code=303,
        )

    role = "admin"
    async with rt.session_factory() as session:
        user_row = (
            await session.execute(select(User).where(User.username == uname, User.is_active.is_(True)))
        ).scalar_one_or_none()
        valid = False
        if user_row and user_row.password_hash:
            valid = verify_password_constant_time(user_row.password_hash, password)
            role = user_row.role or "operator"
        elif uname == "admin":
            row = await session.get(AppSetting, "admin_password_hash")
            valid = verify_password_constant_time(row.value if row else None, password)
            role = "admin"
        else:
            # Dummy Argon2id verification prevents username enumeration via response timing
            verify_password_constant_time(None, password)

        if not valid:
            lock = rt.rate_limiter.record_failure(client_ip, uname)
            await record_audit(session, actor=client_ip, action="login_failed", target=uname, status="denied")
            msg = f"Invalid credentials. Locked for {lock}s." if lock else "Invalid username or password."
            return RedirectResponse(url=f"/login?err={quote_plus(msg)}", status_code=303)

        if user_row:
            user_row.last_login_at = datetime.now(UTC)
            await session.commit()
        session_version = user_row.session_version if user_row else 1
        rt.rate_limiter.record_success(client_ip, uname)
        await record_audit(session, actor=uname, action="login_succeeded", summary=f"role={role}")

    cookie = rt.signer.create_session_cookie(uname, role=role, session_version=session_version)
    is_https = request.url.scheme == "https" or rt.settings.public_url.lower().startswith("https://")
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        "lux_session",
        cookie,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=86400 * 7,
    )
    return resp


@router.post("/logout")
async def logout(request: Request, csrf_token: str = Form(default="")):
    user = get_current_admin(request)
    if user:
        require_csrf(request, csrf_token, user)
        rt = get_runtime(request)
        async with rt.session_factory() as session:
            user_row = (await session.execute(select(User).where(User.username == user))).scalar_one_or_none()
            if user_row:
                user_row.session_version = (user_row.session_version or 1) + 1
                await session.commit()
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie("lux_session")
    return resp


@router.post("/account/password")
async def change_own_password(
    request: Request,
    csrf_token: str = Form(...),
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    next_url: str = Form("/"),
):
    """Self-service password update for any authenticated user (admin, operator, or viewer)."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    dest_base = _safe_next_url(next_url, "/")
    sep = "&" if "?" in dest_base else "?"
    if len(new_password) < 8 or new_password != confirm_password:
        return RedirectResponse(
            url=f"{dest_base}{sep}err={quote_plus('New passwords must match and be at least 8 characters.')}",
            status_code=303,
        )
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        user_row = (await session.execute(select(User).where(User.username == auth))).scalar_one_or_none()
        stored_hash = user_row.password_hash if user_row and user_row.password_hash else None
        if not stored_hash and auth == "admin":
            row = await session.get(AppSetting, "admin_password_hash")
            stored_hash = row.value if row else None
        if not verify_password_constant_time(stored_hash, current_password):
            return RedirectResponse(
                url=f"{dest_base}{sep}err={quote_plus('Current password is incorrect.')}",
                status_code=303,
            )
        pw_hash = hash_password(new_password)
        new_sv = 1
        role = get_current_role(request)
        if user_row:
            user_row.password_hash = pw_hash
            user_row.session_version = (user_row.session_version or 1) + 1
            new_sv = user_row.session_version
            role = user_row.role or role
        if auth == "admin":
            adm_row = await session.get(AppSetting, "admin_password_hash")
            if adm_row:
                adm_row.value = pw_hash
            else:
                session.add(AppSetting(key="admin_password_hash", value=pw_hash))
            flag = await session.get(AppSetting, "admin_password_needs_change")
            if flag:
                flag.value = "false"
        await session.commit()
        await record_audit(session, actor=auth, action="user_password_changed", target=auth)

    resp = RedirectResponse(url=f"{dest_base}{sep}ok={quote_plus('Password updated (Argon2id).')}", status_code=303)
    is_https = request.url.scheme == "https" or rt.settings.public_url.lower().startswith("https://")
    resp.set_cookie(
        "lux_session",
        rt.signer.create_session_cookie(auth, role=role, session_version=new_sv),
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=86400 * 7,
    )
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


def _wants_json(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    xrw = (request.headers.get("x-requested-with") or "").lower()
    return "application/json" in accept or xrw == "xmlhttprequest"


def _require_auth_or_json(request: Request) -> str | RedirectResponse | JSONResponse:
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse) and _wants_json(request):
        return JSONResponse({"ok": False, "error": "Session expired. Please sign in again."}, status_code=401)
    return auth


async def _host_run_response(
    request: Request,
    rt,
    run_id: str,
    host_id: str,
    job_name: str,
    *,
    redirect_after: str = "",
):
    if _wants_json(request):
        result_id = ""
        async with rt.session_factory() as session:
            res = (
                await session.execute(
                    select(HostRunResult.id).where(
                        HostRunResult.job_run_id == run_id,
                        HostRunResult.host_id == host_id,
                    )
                )
            ).scalar_one_or_none()
            if not res:
                res = (
                    await session.execute(
                        select(HostRunResult.id).where(HostRunResult.job_run_id == run_id).limit(1)
                    )
                ).scalar_one_or_none()
            if res:
                result_id = res
        payload = {"ok": True, "run_id": run_id, "result_id": result_id, "host_id": host_id, "job_name": job_name}
        if redirect_after:
            payload["redirect_after"] = redirect_after
        return JSONResponse(payload)
    return RedirectResponse(url=f"/runs/{run_id}", status_code=303)


def _host_err_response(request: Request, redirect_url: str, message: str, status_code: int = 400):
    if _wants_json(request):
        return JSONResponse({"ok": False, "error": message}, status_code=status_code)
    sep = "&" if "?" in redirect_url else "?"
    return RedirectResponse(url=f"{redirect_url}{sep}err={quote_plus(message)}", status_code=303)


def _format_duration(started_at, finished_at) -> str:
    if not started_at or not finished_at:
        return "—"
    s = started_at.replace(tzinfo=None)
    e = finished_at.replace(tzinfo=None)
    secs = max(0, int((e - s).total_seconds()))
    if secs < 60:
        return f"{secs}s"
    mins, rem = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins}m"


@router.get("/")
async def dashboard_home(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        all_hosts = (
            await session.execute(
                select(Host)
                .options(selectinload(Host.facts), selectinload(Host.remote_instance))
                .where(Host.status.in_(("active", "offline")))
                .order_by(Host.hostname)
            )
        ).scalars().all()
        metric_samples = (
            await session.execute(
                select(FleetMetricSample).order_by(FleetMetricSample.sampled_at.desc()).limit(24)
            )
        ).scalars().all()
        metric_samples = list(reversed(metric_samples))
        recent_runs = (
            await session.execute(
                select(JobRun)
                .options(selectinload(JobRun.results))
                .order_by(JobRun.started_at.desc())
                .limit(8)
            )
        ).scalars().all()
        enabled_schedules = (
            await session.execute(
                select(Schedule)
                .options(selectinload(Schedule.job_template))
                .where(Schedule.is_enabled.is_(True))
                .order_by(Schedule.next_run_at.asc())
            )
        ).scalars().all()
        templates_count = len((await session.execute(select(JobTemplate.id))).all())

        total_cnt = len(all_hosts)
        offline_cnt = sum(1 for h in all_hosts if h.status == "offline")
        online_cnt = total_cnt - offline_cnt
        compliant_cnt = sum(
            1 for h in all_hosts if h.pending_updates_count == 0 and not h.reboot_required and h.status != "offline"
        )
        agent_hosts_cnt = sum(1 for h in all_hosts if h.transport_mode in ("agent", "hybrid"))
        ssh_hosts_cnt = total_cnt - agent_hosts_cnt

        attention_items: list[dict[str, object]] = []
        for h in all_hosts:
            badges: list[dict[str, str]] = []
            severity = 0
            if h.status == "offline":
                badges.append({"text": "Offline", "cls": "badge-danger"})
                severity += 100
            if h.reboot_required:
                badges.append({"text": "Reboot", "cls": "badge-danger"})
                severity += 80
            if h.pending_updates_count > 0:
                badges.append({"text": f"{h.pending_updates_count} updates", "cls": "badge-warn"})
                severity += min(50, h.pending_updates_count * 5)
            if h.disk_max_used_pct is not None and h.disk_max_used_pct >= 85:
                badges.append({"text": f"Disk {int(h.disk_max_used_pct)}%", "cls": "badge-danger"})
                severity += 60
            if any(f.status in ("warning", "drift", "error") for f in h.facts):
                badges.append({"text": "Drift / Probe", "cls": "badge-warn"})
                severity += 30
            if badges:
                attention_items.append({"host": h, "badges": badges, "severity": severity})
        attention_items.sort(key=lambda item: (-int(item["severity"]), item["host"].hostname.lower()))

        kpis = {
            "total": total_cnt,
            "online": online_cnt,
            "offline": offline_cnt,
            "compliant": compliant_cnt,
            "windows": sum(1 for h in all_hosts if h.os_family == "windows"),
            "linux": sum(1 for h in all_hosts if h.os_family == "linux"),
            "pending_hosts": sum(1 for h in all_hosts if h.pending_updates_count > 0),
            "pending_total": sum(h.pending_updates_count for h in all_hosts),
            "reboot_required": sum(1 for h in all_hosts if h.reboot_required),
            "agents_online": sum(1 for h in all_hosts if h.agent_online),
            "agent_hosts": agent_hosts_cnt,
            "ssh_hosts": ssh_hosts_cnt,
            "attention_count": len(attention_items),
            "compliance_pct": int(round((compliant_cnt / total_cnt) * 100)) if total_cnt else 100,
        }

        compliance_points = [
            {"label": m.sampled_at.strftime("%m/%d %H:%M"), "pct": m.compliance_pct}
            for m in metric_samples
        ]
        if not compliance_points:
            compliance_points = [{"label": "Now", "pct": kpis["compliance_pct"]}]

        local_host_count = sum(1 for h in all_hosts if h.remote_instance_id is None)
        remote_host_counts: dict[str, int] = {}
        for h in all_hosts:
            if h.remote_instance_id:
                remote_host_counts[h.remote_instance_id] = remote_host_counts.get(h.remote_instance_id, 0) + 1

        run_durations = {r.id: _format_duration(r.started_at, r.finished_at) for r in recent_runs}

        return await render_page(
            request,
            session,
            "dashboard.html",
            {
                "kpis": kpis,
                "compliance_points": compliance_points,
                "attention_hosts": attention_items[:8],
                "recent_runs": recent_runs,
                "run_durations": run_durations,
                "upcoming_schedules": enabled_schedules[:5],
                "active_schedules_count": len(enabled_schedules),
                "templates_count": templates_count,
                "local_host_count": local_host_count,
                "remote_host_counts": remote_host_counts,
            },
            active_nav="dashboard",
            username=auth,
        )


@router.get("/assets")
async def asset_inventory(
    request: Request,
    instance: str = "all",
    os_filter: str = "all",
    server_type: str = "all",
    q: str = "",
    tag: str = "",
    attention: str = "",
    sort: str = "hostname",
    order: str = "asc",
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
        job_templates = (await session.execute(select(JobTemplate).order_by(JobTemplate.name))).scalars().all()

        all_tags = sorted({t for h in all_hosts for t in (h.tags or []) if t})

        filtered = list(all_hosts)
        if instance == "local":
            filtered = [h for h in filtered if h.remote_instance_id is None]
        elif instance != "all":
            filtered = [h for h in filtered if h.remote_instance and h.remote_instance.slug == instance]

        if os_filter in ("windows", "linux"):
            filtered = [h for h in filtered if h.os_family == os_filter]

        if server_type != "all" and server_type in SERVER_TYPE_LABELS:
            filtered = [h for h in filtered if (h.server_type or "server") == server_type]

        if tag.strip():
            filtered = [h for h in filtered if tag.strip() in (h.tags or [])]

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
                or needle in (h.server_type or "").lower()
                or needle in SERVER_TYPE_LABELS.get(h.server_type or "server", "").lower()
                or needle in (h.serial_number or "").lower()
                or needle in (h.asset_tag or "").lower()
                or needle in (h.owner or "").lower()
                or needle in (h.model or "").lower()
                or any(needle in t.lower() for t in (h.tags or []))
                or any(needle in (f.summary_badge or "").lower() for f in h.facts)
            ]

        rev = order == "desc"
        if sort == "updates":
            filtered.sort(key=lambda h: h.pending_updates_count, reverse=rev)
        elif sort == "disk":
            filtered.sort(key=lambda h: h.disk_max_used_pct if h.disk_max_used_pct is not None else -1, reverse=rev)
        elif sort == "uptime":
            filtered.sort(key=lambda h: h.uptime_seconds or 0, reverse=rev)
        elif sort == "os":
            filtered.sort(key=lambda h: (h.os_version_summary or h.os_family).lower(), reverse=rev)
        elif sort == "status":
            filtered.sort(key=lambda h: (h.status, h.reboot_required), reverse=rev)
        elif sort == "ip":
            filtered.sort(key=lambda h: (h.address or "").lower(), reverse=rev)
        elif sort == "server_type":
            filtered.sort(key=lambda h: (h.server_type or "server").lower(), reverse=rev)
        elif sort == "owner":
            filtered.sort(key=lambda h: (h.owner or "").lower(), reverse=rev)
        elif sort == "location":
            filtered.sort(key=lambda h: (h.location or "").lower(), reverse=rev)
        elif sort == "asset_tag":
            filtered.sort(key=lambda h: (h.asset_tag or "").lower(), reverse=rev)
        elif sort == "serial":
            filtered.sort(key=lambda h: (h.serial_number or "").lower(), reverse=rev)
        elif sort == "warranty":
            filtered.sort(key=lambda h: (h.warranty_expires or "").lower(), reverse=rev)
        elif sort == "last_seen":
            filtered.sort(
                key=lambda h: h.last_seen_at.timestamp() if h.last_seen_at else 0.0,
                reverse=rev,
            )
        else:
            filtered.sort(key=lambda h: h.hostname.lower(), reverse=rev)

        self_addrs, self_names = _get_self_identifiers(request, rt.settings.public_url)
        self_host_ids = {h.id for h in all_hosts if _is_self_lux_host(h, self_addrs, self_names)}
        active_columns = await _load_user_asset_columns(session, auth)

        return await render_page(
            request,
            session,
            "fleet.html",
            {
                "hosts": filtered,
                "self_host_ids": self_host_ids,
                "active_columns": active_columns,
                "asset_columns_catalog": ASSET_COLUMNS,
                "default_asset_columns": DEFAULT_ASSET_COLUMNS,
                "total_hosts_count": len(all_hosts),
                "reboot_pending_count": sum(
                    1
                    for h in all_hosts
                    if h.reboot_required
                    and not h.remote_instance_id
                    and not h.maintenance_mode
                    and h.id not in self_host_ids
                ),
                "pending_patch_count": sum(1 for h in all_hosts if h.pending_updates_count > 0 and not h.remote_instance_id and not h.maintenance_mode),
                "all_tags": all_tags,
                "networks": networks,
                "credentials": credentials,
                "proxmox_servers": proxmox_servers,
                "job_templates": job_templates,
                "filter_instance": instance,
                "filter_os": os_filter,
                "filter_type": server_type,
                "filter_q": q,
                "filter_tag": tag,
                "filter_attention": attention,
                "sort_by": sort,
                "sort_order": order,
            },
            active_nav="fleet",
            username=auth,
        )


@router.post("/assets/columns")
async def save_asset_columns(
    request: Request,
    csrf_token: str = Form(...),
    columns: str = Form(""),
    reset: str = Form(""),
    next_url: str = Form("/assets"),
):
    """Persist per-user visible columns and ordering for the Asset Inventory table."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        if _wants_json(request):
            return JSONResponse({"ok": False, "error": "Authentication required."}, status_code=401)
        return auth
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    if reset == "1":
        clean_cols = list(DEFAULT_ASSET_COLUMNS)
    else:
        seen: set[str] = set()
        clean_cols = []
        for raw in (columns or "").split(","):
            k = raw.strip()
            if k in ASSET_COLUMN_MAP and k not in seen:
                clean_cols.append(k)
                seen.add(k)
        if not clean_cols:
            clean_cols = list(DEFAULT_ASSET_COLUMNS)

    key = f"ui_asset_columns:{auth}"
    async with rt.session_factory() as session:
        row = await session.get(AppSetting, key)
        serialized = json.dumps(clean_cols)
        if row:
            row.value = serialized
        else:
            session.add(AppSetting(key=key, value=serialized))
        await session.commit()

    if _wants_json(request):
        return JSONResponse({"ok": True, "columns": clean_cols})
    return RedirectResponse(url=_safe_next_url(next_url, "/assets"), status_code=303)


@router.get("/hosts/export.csv")
async def export_hosts_csv(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        hosts = (
            await session.execute(
                select(Host)
                .options(selectinload(Host.network), selectinload(Host.remote_instance))
                .where(Host.status.in_(("active", "offline")))
                .order_by(Host.hostname)
            )
        ).scalars().all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Instance", "Network", "Hostname", "Address", "Type", "OS", "OS Summary", "Status", "Transport",
        "Pending Updates", "Reboot Required", "Max Disk %", "Manufacturer", "Model", "Serial Number",
        "MAC Address", "Asset Tag", "Owner", "Location", "Warranty Expires", "Tags",
    ])
    for h in hosts:
        writer.writerow([
            _csv_safe(h.remote_instance.name if h.remote_instance else "Local"),
            _csv_safe(h.network.name if h.network else ""),
            _csv_safe(h.hostname),
            _csv_safe(h.address),
            _csv_safe(SERVER_TYPE_LABELS.get(h.server_type or "server", h.server_type or "server")),
            _csv_safe(h.os_family),
            _csv_safe(h.os_version_summary),
            _csv_safe(h.status),
            _csv_safe(h.transport_mode),
            h.pending_updates_count,
            h.reboot_required,
            h.disk_max_used_pct if h.disk_max_used_pct is not None else "",
            _csv_safe(h.manufacturer),
            _csv_safe(h.model),
            _csv_safe(h.serial_number),
            _csv_safe(h.mac_address),
            _csv_safe(h.asset_tag),
            _csv_safe(h.owner),
            _csv_safe(h.location),
            _csv_safe(h.warranty_expires),
            _csv_safe(", ".join(h.tags or [])),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=lux-asset-inventory.csv"},
    )


@router.get("/hosts/export.json")
async def export_hosts_json(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        hosts = (
            await session.execute(
                select(Host)
                .options(selectinload(Host.network), selectinload(Host.remote_instance), selectinload(Host.facts))
                .where(Host.status.in_(("active", "offline")))
                .order_by(Host.hostname)
            )
        ).scalars().all()
    payload = [
        {
            "id": h.id,
            "instance": h.remote_instance.name if h.remote_instance else "Local",
            "network": h.network.name if h.network else "",
            "hostname": h.hostname,
            "address": h.address,
            "server_type": h.server_type or "server",
            "os_family": h.os_family,
            "os_version_summary": h.os_version_summary,
            "status": h.status,
            "transport_mode": h.transport_mode,
            "pending_updates_count": h.pending_updates_count,
            "reboot_required": h.reboot_required,
            "disk_max_used_pct": h.disk_max_used_pct,
            "manufacturer": h.manufacturer,
            "model": h.model,
            "serial_number": h.serial_number,
            "bios_version": h.bios_version,
            "mac_address": h.mac_address,
            "asset_tag": h.asset_tag,
            "owner": h.owner,
            "location": h.location,
            "purchase_date": h.purchase_date,
            "warranty_expires": h.warranty_expires,
            "maintenance_mode": h.maintenance_mode,
            "tags": h.tags or [],
            "facts": [{"slug": f.probe_slug, "badge": f.summary_badge, "status": f.status} for f in h.facts],
        }
        for h in hosts
    ]
    return JSONResponse(
        payload,
        headers={"Content-Disposition": "attachment; filename=lux-asset-inventory.json"},
    )


@router.post("/hosts/fleet-action")
async def fleet_wide_action(
    request: Request,
    csrf_token: str = Form(...),
    action: str = Form(...),
    next_url: str = Form("/assets"),
):
    """Trigger fleet-wide Scan All, Patch Pending, Reboot Pending, or Reboot All across local managed hosts."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    dest_base = _safe_next_url(next_url, "/assets")
    sep = "&" if "?" in dest_base else "?"

    async with rt.session_factory() as session:
        local_hosts = (
            await session.execute(
                select(Host)
                .options(selectinload(Host.facts))
                .where(Host.remote_instance_id.is_(None), Host.status.in_(("active", "offline")))
                .order_by(Host.hostname)
            )
        ).scalars().all()
        self_addrs, self_names = _get_self_identifiers(request, rt.settings.public_url)

        if action == "scan_all":
            targets = [h.id for h in local_hosts]
            if not targets:
                return RedirectResponse(url=f"{dest_base}{sep}err={quote_plus('No local hosts available to scan.')}", status_code=303)
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=targets,
                job_type="inventory",
                job_name="Fleet-Wide Inventory Scan",
                triggered_by=auth,
            )
            await record_audit(session, actor=auth, action="fleet_scan_all", summary=f"{len(targets)} host(s)")
            return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

        if action == "patch_pending":
            targets = [h.id for h in local_hosts if h.pending_updates_count > 0 and not h.maintenance_mode]
            if not targets:
                return RedirectResponse(
                    url=f"{dest_base}{sep}ok={quote_plus('No active non-maintenance hosts have pending updates.')}",
                    status_code=303,
                )
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=targets,
                job_type="os_update",
                job_name="Fleet Patch (Pending Hosts)",
                config={"uso_refresh": True, "reboot_policy": "never"},
                triggered_by=auth,
            )
            await record_audit(session, actor=auth, action="fleet_patch_pending", summary=f"{len(targets)} host(s)")
            return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

        if action == "reboot_pending":
            candidates = [h for h in local_hosts if h.reboot_required and not h.maintenance_mode]
            skipped_self = [h for h in candidates if _is_self_lux_host(h, self_addrs, self_names)]
            targets = [h.id for h in candidates if h not in skipped_self]
            if not targets:
                if skipped_self:
                    sh = skipped_self[0]
                    msg = f"Skipped Lux server {sh.hostname} ({sh.address}) from fleet reboot to avoid interrupting Lux — reboot it individually from its host page."
                else:
                    msg = "No active non-maintenance hosts currently require a reboot."
                return RedirectResponse(url=f"{dest_base}{sep}ok={quote_plus(msg)}", status_code=303)
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=targets,
                job_type="reboot",
                job_name="Reboot Pending Hosts",
                config={"verify_after_reboot": True, "reboot_initial_delay": 15},
                triggered_by=auth,
            )
            await record_audit(session, actor=auth, action="fleet_reboot_pending", summary=f"{len(targets)} host(s)")
            if skipped_self:
                sh = skipped_self[0]
                note = f"Skipped Lux server {sh.hostname} ({sh.address}) so Lux does not reboot mid-run."
                return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus(note)}", status_code=303)
            return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

        if action == "reboot_all":
            candidates = [h for h in local_hosts if not h.maintenance_mode]
            skipped_self = [h for h in candidates if _is_self_lux_host(h, self_addrs, self_names)]
            targets = [h.id for h in candidates if h not in skipped_self]
            if not targets:
                if skipped_self:
                    sh = skipped_self[0]
                    msg = f"Skipped Lux server {sh.hostname} ({sh.address}) from Reboot All to avoid interrupting Lux — reboot it individually from its host page."
                    return RedirectResponse(url=f"{dest_base}{sep}ok={quote_plus(msg)}", status_code=303)
                return RedirectResponse(
                    url=f"{dest_base}{sep}err={quote_plus('No active non-maintenance hosts available to reboot.')}",
                    status_code=303,
                )
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=targets,
                job_type="reboot",
                job_name="Reboot All Hosts",
                config={"verify_after_reboot": True, "reboot_initial_delay": 15},
                triggered_by=auth,
            )
            await record_audit(session, actor=auth, action="fleet_reboot_all", summary=f"{len(targets)} host(s)")
            if skipped_self:
                sh = skipped_self[0]
                note = f"Skipped Lux server {sh.hostname} ({sh.address}) so Lux does not reboot mid-run."
                return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus(note)}", status_code=303)
            return RedirectResponse(url=f"/runs/{run_id}", status_code=303)

    return RedirectResponse(url=f"{dest_base}{sep}err={quote_plus('Unknown fleet action.')}", status_code=303)


@router.post("/hosts/bulk")
async def bulk_host_action(
    request: Request,
    csrf_token: str = Form(...),
    action: str = Form(...),
    host_ids: list[str] = Form(default=[]),
    tag_value: str = Form(""),
    network_id: str = Form(""),
    server_type: str = Form(""),
    template_id: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    if not host_ids:
        return RedirectResponse(url=f"/assets?err={quote_plus('Select at least one host first.')}", status_code=303)
    rt = get_runtime(request)

    if action == "scan":
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=host_ids, job_type="inventory", job_name="Bulk Inventory Scan", triggered_by=auth
        )
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
    if action == "patch":
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=host_ids,
            job_type="os_update",
            job_name="Bulk OS Updates",
            config={"uso_refresh": True, "reboot_policy": "never"},
            triggered_by=auth,
        )
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
    if action == "reboot":
        self_addrs, self_names = _get_self_identifiers(request, rt.settings.public_url)
        async with rt.session_factory() as session:
            selected = (
                await session.execute(select(Host).options(selectinload(Host.facts)).where(Host.id.in_(host_ids)))
            ).scalars().all()
        skipped_self = [h for h in selected if _is_self_lux_host(h, self_addrs, self_names)]
        safe_ids = [h.id for h in selected if h not in skipped_self]
        if not safe_ids:
            sh = skipped_self[0] if skipped_self else None
            msg = (
                f"Skipped Lux server {sh.hostname} ({sh.address}) from bulk reboot — reboot it individually from its host page."
                if sh
                else "No eligible hosts selected."
            )
            return RedirectResponse(url=f"/assets?ok={quote_plus(msg)}", status_code=303)
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=safe_ids,
            job_type="reboot",
            job_name="Bulk Host Reboot",
            config={"verify_after_reboot": True, "reboot_initial_delay": 15},
            triggered_by=auth,
        )
        if skipped_self:
            sh = skipped_self[0]
            note = f"Skipped Lux server {sh.hostname} ({sh.address}) so Lux does not reboot mid-run."
            return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus(note)}", status_code=303)
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
    if action == "template" and template_id:
        try:
            run_id = await rt.orchestrator.start_from_template(
                template_id, target_selector={"host_ids": host_ids}, triggered_by=auth
            )
            return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
        except Exception as exc:
            return RedirectResponse(url=f"/assets?err={quote_plus(str(exc))}", status_code=303)

    async with rt.session_factory() as session:
        hosts = (await session.execute(select(Host).where(Host.id.in_(host_ids)))).scalars().all()
        if action == "add_tag" and tag_value.strip():
            new_tag = tag_value.strip()
            for h in hosts:
                cur = list(h.tags or [])
                if new_tag not in cur:
                    cur.append(new_tag)
                    h.tags = cur
            await session.commit()
            msg = f"Added tag '{new_tag}' to {len(hosts)} host(s)."
        elif action == "remove_tag" and tag_value.strip():
            rem_tag = tag_value.strip()
            for h in hosts:
                h.tags = [t for t in (h.tags or []) if t != rem_tag]
            await session.commit()
            msg = f"Removed tag '{rem_tag}' from {len(hosts)} host(s)."
        elif action == "assign_network":
            for h in hosts:
                if not h.remote_instance_id:
                    h.network_id = network_id or None
            await session.commit()
            msg = f"Updated network assignment for {len(hosts)} host(s)."
        elif action == "set_type" and server_type in SERVER_TYPE_LABELS:
            for h in hosts:
                if not h.remote_instance_id:
                    h.server_type = server_type
            await session.commit()
            msg = f"Set server type to {SERVER_TYPE_LABELS[server_type]} for {len(hosts)} host(s)."
        elif action in ("maintenance_on", "maintenance_off"):
            state = action == "maintenance_on"
            for h in hosts:
                h.maintenance_mode = state
            await session.commit()
            msg = f"Maintenance mode {'enabled' if state else 'disabled'} for {len(hosts)} host(s)."
        elif action == "delete":
            for h in hosts:
                await rt.agent_gateway.disconnect(h.id)
                await session.delete(h)
            await session.commit()
            msg = f"Deleted {len(hosts)} host(s)."
        else:
            return RedirectResponse(url=f"/assets?err={quote_plus('Invalid bulk action or missing parameter.')}", status_code=303)
        await record_audit(session, actor=auth, action=f"bulk_{action}", summary=f"{len(hosts)} host(s)")
    return RedirectResponse(url=f"/assets?ok={quote_plus(msg)}", status_code=303)


@router.get("/search/palette")
async def command_palette_search(request: Request, q: str = ""):
    """Fast JSON lookup powering the global Ctrl+K Command Palette."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"items": []}, status_code=401)
    rt = get_runtime(request)
    needle = q.strip().lower()
    items: list[dict[str, str]] = []

    static_nav = [
        {"group": "Navigate", "title": "Dashboard", "sub": "Fleet health overview, KPIs & recent runs", "url": "/"},
        {"group": "Navigate", "title": "Asset Inventory", "sub": "Manage hosts, filters, tags & bulk actions", "url": "/assets"},
        {"group": "Navigate", "title": "Jobs & Artifact Vault", "sub": "Templates, patch chains, ad-hoc runs", "url": "/jobs"},
        {"group": "Navigate", "title": "Schedules", "sub": "Cron maintenance windows", "url": "/schedules"},
        {"group": "Navigate", "title": "Software Audit", "sub": "Fleet-wide installed software search", "url": "/software"},
        {"group": "Navigate", "title": "Networks & Discovery", "sub": "CIDR discovery & network ranges", "url": "/networks"},
    ]
    if get_current_role(request) == "admin":
        static_nav.extend(
            [
                {"group": "Settings", "title": "Appearance", "sub": "Brand, theme, logos & colors", "url": "/settings?tab=appearance"},
                {"group": "Settings", "title": "Instances & Federation", "sub": "Hub & Spoke links", "url": "/settings?tab=instances"},
                {"group": "Settings", "title": "Credentials & Agents", "sub": "SSH keys, passwords & compiled agent installers", "url": "/settings?tab=credentials"},
                {"group": "Settings", "title": "Alerts & Digest", "sub": "Telegram, Email, Discord, Slack, ntfy, Pushover, Teams", "url": "/settings?tab=alerts"},
                {"group": "Settings", "title": "Custom Fact Probes", "sub": "User-defined PowerShell/Bash probes", "url": "/settings?tab=probes"},
                {"group": "Settings", "title": "AI Portal & API", "sub": "MCP tokens & human-in-the-loop approvals", "url": "/settings?tab=ai"},
                {"group": "Settings", "title": "Users & RBAC", "sub": "Manage Admin, Operator, and Viewer accounts", "url": "/settings?tab=users"},
                {"group": "Settings", "title": "System & Audit", "sub": "Password, SQLite backup & audit log", "url": "/settings?tab=system"},
            ]
        )
    for nav in static_nav:
        if not needle or needle in nav["title"].lower() or needle in nav["sub"].lower():
            items.append(nav)

    async with rt.session_factory() as session:
        hosts = (
            await session.execute(
                select(Host).where(Host.status.in_(("active", "offline"))).order_by(Host.hostname).limit(100)
            )
        ).scalars().all()
        for h in hosts:
            if not needle or needle in h.hostname.lower() or needle in h.address.lower() or needle in (h.serial_number or "").lower() or needle in (h.asset_tag or "").lower():
                items.append({
                    "group": "Assets",
                    "title": h.hostname,
                    "sub": f"{h.address} · {h.os_family.upper()} · {h.pending_updates_count} pending",
                    "url": f"/hosts/{h.id}",
                })
                if len(items) >= 35:
                    break

        tpls = (await session.execute(select(JobTemplate).order_by(JobTemplate.name).limit(30))).scalars().all()
        for t in tpls:
            if not needle or needle in t.name.lower() or needle in t.job_type.lower():
                items.append({"group": "Job Templates", "title": t.name, "sub": f"{t.job_type} ({t.rollout_strategy})", "url": "/jobs"})

        runs = (await session.execute(select(JobRun).order_by(JobRun.started_at.desc()).limit(10))).scalars().all()
        for r in runs:
            if not needle or needle in r.job_name.lower() or needle in r.id.lower():
                items.append({"group": "Recent Runs", "title": f"{r.job_name} ({r.status})", "sub": r.id[:8], "url": f"/runs/{r.id}"})

        if needle and len(needle) >= 2:
            sw_rows = (
                await session.execute(
                    select(InstalledSoftware.name)
                    .where(InstalledSoftware.name.ilike(f"%{needle}%"))
                    .distinct()
                    .limit(6)
                )
            ).all()
            for (sw_name,) in sw_rows:
                items.append({
                    "group": "Software",
                    "title": sw_name,
                    "sub": "Search in Software Audit",
                    "url": f"/software?q={quote_plus(sw_name)}",
                })

    return JSONResponse({"items": items[:30]})


@router.post("/hosts/add")
async def add_host(
    request: Request,
    csrf_token: str = Form(...),
    hostname: str = Form(...),
    address: str = Form(...),
    ssh_port: int = Form(22),
    os_family: str = Form("windows"),
    server_type: str = Form("server"),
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
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    clean_pve_node: str | None = None
    if proxmox_node.strip():
        try:
            clean_pve_node = validate_proxmox_node(proxmox_node)
        except ValueError as exc:
            return RedirectResponse(url=f"/assets?err={quote_plus(str(exc))}", status_code=303)

    async with rt.session_factory() as session:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        host = Host(
            hostname=hostname.strip(),
            address=address.strip(),
            ssh_port=ssh_port or 22,
            os_family=os_family if os_family in ("windows", "linux") else "unknown",
            server_type=server_type if server_type in SERVER_TYPE_LABELS else "server",
            transport_mode=transport_mode if transport_mode in ("ssh", "agent", "hybrid") else "ssh",
            network_id=network_id or None,
            credential_id=credential_id or None,
            proxmox_server_id=proxmox_server_id or None,
            proxmox_node=clean_pve_node,
            proxmox_vmid=int(proxmox_vmid) if proxmox_vmid.strip().isdigit() else None,
            tags=tag_list,
            status="active",
        )
        session.add(host)
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/assets?err={quote_plus(f'Could not add host: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="host_added", target=host.hostname)
    return RedirectResponse(url=f"/assets?ok={quote_plus(f'Host {hostname.strip()} added.')}", status_code=303)


async def _resolve_host_offboard_context(session, rt, host: Host) -> dict[str, object]:
    """Resolve the host's SSH public key, scan username, and compiled agent service name for offboarding."""
    branding = await load_branding(session, rt.settings)
    svc_name = branding.agent_service_name or "lux-agent"
    username = "lux-agent"
    public_key = ""
    cred_name = ""
    try:
        resolved = await resolve_host_credential(session, rt.vault, host)
        if resolved.username:
            username = resolved.username
        cred_name = resolved.name
        cred_row = await session.get(Credential, resolved.credential_id)
        if cred_row and cred_row.public_key:
            public_key = cred_row.public_key.strip()
    except Exception:
        pass

    is_agent = host.transport_mode in ("agent", "hybrid")
    protected = is_protected_user(host.os_family, username)
    if host.os_family == "windows":
        default_cmd = build_windows_offboard_command(
            public_key=public_key,
            username=username,
            service_name=svc_name,
            remove_ssh_key=bool(public_key),
            remove_firewall_rule=bool(public_key),
            remove_user=False,
            remove_agent=is_agent,
            remove_openssh=False,
            detached=False,
        )
        default_cmd_nosudo = default_cmd
    else:
        default_cmd = build_linux_offboard_command(
            public_key=public_key,
            username=username,
            service_name=svc_name,
            remove_ssh_key=bool(public_key),
            remove_sudoers=bool(public_key) and not protected,
            remove_user=False,
            remove_agent=is_agent,
            remove_openssh=False,
            use_sudo=True,
            detached=False,
        )
        default_cmd_nosudo = build_linux_offboard_command(
            public_key=public_key,
            username=username,
            service_name=svc_name,
            remove_ssh_key=bool(public_key),
            remove_sudoers=bool(public_key) and not protected,
            remove_user=False,
            remove_agent=is_agent,
            remove_openssh=False,
            use_sudo=False,
            detached=False,
        )
    return {
        "username": username,
        "cred_name": cred_name,
        "public_key": public_key,
        "has_ssh_key": bool(public_key),
        "service_name": svc_name,
        "is_agent": is_agent,
        "is_protected_user": protected,
        "default_cmd": default_cmd,
        "default_cmd_nosudo": default_cmd_nosudo,
    }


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

        recent_snaps = (
            await session.execute(
                select(InventorySnapshot)
                .where(InventorySnapshot.host_id == host.id)
                .order_by(InventorySnapshot.collected_at.desc())
                .limit(20)
            )
        ).scalars().all()
        latest_snap = recent_snaps[0] if recent_snaps else None
        latest_sec = next((s.security_info for s in recent_snaps if s.security_info), {})
        change_history = compute_host_change_history(recent_snaps)

        disk_trend: list[dict] = []
        for s in reversed(recent_snaps):
            disks = (s.hardware_info or {}).get("disks") or []
            pcts = [int(d["used_pct"]) for d in disks if isinstance(d, dict) and d.get("used_pct") is not None]
            if pcts:
                disk_trend.append({"label": s.collected_at.strftime("%m/%d"), "used_pct": max(pcts)})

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

        self_addrs, self_names = _get_self_identifiers(request, rt.settings.public_url)
        is_self_host = _is_self_lux_host(host, self_addrs, self_names)
        offboard_ctx = (
            await _resolve_host_offboard_context(session, rt, host)
            if not host.remote_instance_id
            else None
        )

        bg_out = ""
        bg_key = request.query_params.get("bg_key", "")
        if bg_key:
            bg_payload = rt.one_time_secrets.pop(bg_key, owner=auth)
            if bg_payload and bg_payload.get("kind") == "breakglass":
                bg_out = bg_payload.get("output", "")

        return await render_page(
            request,
            session,
            "host_detail.html",
            {
                "host": host,
                "is_self_host": is_self_host,
                "offboard_ctx": offboard_ctx,
                "snapshot": latest_snap,
                "security_info": latest_sec,
                "change_history": change_history,
                "disk_trend": disk_trend,
                "software": software,
                "sw_q": sw_q,
                "recent_results": recent_results,
                "networks": networks,
                "credentials": credentials,
                "proxmox_servers": proxmox_servers,
                "job_templates": templates_list,
                "breakglass_output": bg_out,
            },
            active_nav="fleet",
            username=auth,
        )


@router.get("/hosts/{host_id}/runs/{result_id}")
async def host_run_result_json(request: Request, host_id: str, result_id: str):
    """Return a single host run result & logs as JSON for the in-page Host Detail modal."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        res = (
            await session.execute(
                select(HostRunResult)
                .options(selectinload(HostRunResult.job_run))
                .where(HostRunResult.id == result_id, HostRunResult.host_id == host_id)
            )
        ).scalar_one_or_none()
        if not res:
            return JSONResponse({"error": "Run result not found."}, status_code=404)
        run = res.job_run
        dur_sec: int | None = None
        if res.started_at and res.finished_at:
            dur_sec = max(0, int((res.finished_at - res.started_at).total_seconds()))
        return JSONResponse(
            {
                "id": res.id,
                "run_id": res.job_run_id,
                "job_name": run.job_name if run else res.job_run_id[:8],
                "job_type": run.job_type if run else "",
                "rollout_strategy": run.rollout_strategy if run else "",
                "triggered_by": run.triggered_by if run else "",
                "hostname": res.hostname,
                "status": res.status,
                "exit_code": res.exit_code,
                "transport_used": res.transport_used,
                "credential_used": res.credential_used or "",
                "snapshot_name": res.snapshot_name or "",
                "rebooted": bool(res.rebooted),
                "started_at": res.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if res.started_at else "",
                "finished_at": res.finished_at.strftime("%Y-%m-%d %H:%M:%S UTC") if res.finished_at else "",
                "duration_sec": dur_sec,
                "stdout_log": res.stdout_log or "",
                "stderr_log": res.stderr_log or "",
            }
        )


@router.post("/hosts/{host_id}/edit")
async def edit_host(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    hostname: str = Form(""),
    address: str = Form(...),
    ssh_port: int = Form(22),
    os_family: str = Form("windows"),
    server_type: str = Form(""),
    transport_mode: str = Form("ssh"),
    network_id: str = Form(""),
    credential_id: str = Form(""),
    proxmox_server_id: str = Form(""),
    proxmox_node: str = Form(""),
    proxmox_vmid: str = Form(""),
    mac_address: str = Form(""),
    asset_tag: str = Form(""),
    owner: str = Form(""),
    location: str = Form(""),
    purchase_date: str = Form(""),
    warranty_expires: str = Form(""),
    maintenance_mode: str = Form(""),
    tags: str = Form(""),
    notes: str = Form(""),
    next_url: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    dest_base = _safe_next_url(next_url, f"/hosts/{host_id}")
    sep = "&" if "?" in dest_base else "?"

    clean_pve_node: str | None = None
    if proxmox_node.strip():
        try:
            clean_pve_node = validate_proxmox_node(proxmox_node)
        except ValueError as exc:
            return RedirectResponse(url=f"{dest_base}{sep}err={quote_plus(str(exc))}", status_code=303)

    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host:
            raise HTTPException(status_code=404, detail="Host not found.")
        clean_hostname = hostname.strip()[:255]
        if clean_hostname and clean_hostname != host.hostname:
            dup = (
                await session.execute(
                    select(Host.id).where(
                        Host.remote_instance_id.is_(None),
                        Host.hostname == clean_hostname,
                        Host.id != host.id,
                    )
                )
            ).scalar_one_or_none()
            if dup:
                return RedirectResponse(
                    url=f"{dest_base}{sep}err={quote_plus(f'A host named {clean_hostname} already exists.')}",
                    status_code=303,
                )
            host.hostname = clean_hostname
        host.address = address.strip()
        host.ssh_port = ssh_port or 22
        host.os_family = os_family if os_family in ("windows", "linux") else host.os_family
        if server_type and server_type in SERVER_TYPE_LABELS:
            host.server_type = server_type
        if host.server_type != "docker":
            # Clear any stale Docker socket/daemon error fact when host is not designated as a Docker Host
            stale_df = (
                await session.execute(
                    select(HostFact).where(
                        HostFact.host_id == host.id,
                        HostFact.probe_slug == "docker",
                        HostFact.status != "ok",
                    )
                )
            ).scalar_one_or_none()
            if stale_df is not None:
                await session.delete(stale_df)
        host.transport_mode = transport_mode if transport_mode in ("ssh", "agent", "hybrid") else host.transport_mode
        host.network_id = network_id or None
        host.credential_id = credential_id or None
        host.proxmox_server_id = proxmox_server_id or None
        host.proxmox_node = clean_pve_node
        host.proxmox_vmid = int(proxmox_vmid) if proxmox_vmid.strip().isdigit() else None
        host.mac_address = mac_address.strip()[:64]
        host.asset_tag = asset_tag.strip()[:128]
        host.owner = owner.strip()[:128]
        host.location = location.strip()[:128]
        host.purchase_date = purchase_date.strip()[:32]
        host.warranty_expires = warranty_expires.strip()[:32]
        host.maintenance_mode = maintenance_mode == "1"
        host.tags = [t.strip() for t in tags.split(",") if t.strip()]
        host.notes = notes.strip()
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"{dest_base}{sep}err={quote_plus(f'Could not update host: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="host_updated", target=host.hostname)
    return RedirectResponse(url=f"{dest_base}{sep}ok={quote_plus(f'Host {host.hostname} saved.')}", status_code=303)


@router.post("/hosts/{host_id}/test-connection")
async def test_host_connection_route(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    result = await rt.orchestrator.test_host_connection(host_id)
    key = "ok" if result.get("ok") else "err"
    return RedirectResponse(url=f"/hosts/{host_id}?{key}={quote_plus(str(result.get('detail', '')))}", status_code=303)


@router.post("/hosts/{host_id}/self-update")
async def trigger_agent_self_update(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id], job_type="self_update", job_name="Agent Self-Update", triggered_by=auth
        )
    except ValueError as exc:
        return _host_err_response(request, f"/hosts/{host_id}", str(exc))
    return await _host_run_response(request, rt, run_id, host_id, "Agent Self-Update")


@router.post("/hosts/{host_id}/wol")
async def host_wake_on_lan(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or not host.mac_address:
            return RedirectResponse(
                url=f"/hosts/{host_id}?err={quote_plus('No MAC address recorded for this host. Scan or edit host first.')}",
                status_code=303,
            )
        try:
            norm = send_wake_on_lan(host.mac_address)
            await record_audit(session, actor=auth, action="host_wol_sent", target=host.hostname, summary=norm)
            return RedirectResponse(
                url=f"/hosts/{host_id}?ok={quote_plus(f'Wake-on-LAN magic packet sent to {norm}.')}",
                status_code=303,
            )
        except Exception as exc:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus(f'WoL failed: {exc}')}", status_code=303)


@router.post("/hosts/{host_id}/proxmox/power")
async def host_proxmox_power(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    power_action: str = Form(...),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or not host.proxmox_server_id or not host.proxmox_node or not host.proxmox_vmid:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus('Host is not mapped to a Proxmox VM.')}", status_code=303)
        pve = await session.get(ProxmoxServer, host.proxmox_server_id)
        cred = await session.get(Credential, pve.credential_id) if pve and pve.credential_id else None
        if not pve or not cred:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus('Proxmox API token missing.')}", status_code=303)
        sec = rt.vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        client = ProxmoxClient(pve.api_url, sec["api_token"], verify_tls=pve.verify_tls)
        try:
            await client.vm_power(host.proxmox_node, int(host.proxmox_vmid), power_action)
            await record_audit(session, actor=auth, action=f"proxmox_{power_action}", target=host.hostname)
            return RedirectResponse(url=f"/hosts/{host_id}?ok={quote_plus(f'Proxmox VM {power_action} completed.')}", status_code=303)
        except Exception as exc:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus(f'Proxmox {power_action} failed: {exc}')}", status_code=303)


@router.post("/hosts/{host_id}/proxmox/snapshot")
async def host_proxmox_snapshot_action(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    snap_action: str = Form("create"),
    snapname: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or not host.proxmox_server_id or not host.proxmox_node or not host.proxmox_vmid:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus('Host is not mapped to a Proxmox VM.')}", status_code=303)
        pve = await session.get(ProxmoxServer, host.proxmox_server_id)
        cred = await session.get(Credential, pve.credential_id) if pve and pve.credential_id else None
        if not pve or not cred:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus('Proxmox API token missing.')}", status_code=303)
        sec = rt.vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        client = ProxmoxClient(pve.api_url, sec["api_token"], verify_tls=pve.verify_tls)
        try:
            clean_name = re.sub(r"[^a-zA-Z0-9_-]", "", snapname.strip())
            if snap_action == "rollback":
                if not clean_name:
                    raise ValueError("Provide the snapshot name to roll back to.")
                await client.rollback_snapshot(host.proxmox_node, int(host.proxmox_vmid), clean_name)
                msg = f"Rolled back VM to snapshot '{clean_name}'."
            else:
                name = clean_name or f"lux-manual-{datetime.now(UTC).strftime('%Y%m%d%H%M')}"
                await client.create_snapshot(host.proxmox_node, int(host.proxmox_vmid), name, description="Manual snapshot via Lux")
                msg = f"Created Proxmox snapshot '{name}'."
            await record_audit(session, actor=auth, action=f"proxmox_snapshot_{snap_action}", target=host.hostname, summary=msg)
            return RedirectResponse(url=f"/hosts/{host_id}?ok={quote_plus(msg)}", status_code=303)
        except Exception as exc:
            return RedirectResponse(url=f"/hosts/{host_id}?err={quote_plus(f'Snapshot action failed: {exc}')}", status_code=303)


@router.post("/hosts/{host_id}/proxmox/guest-action")
async def proxmox_ssh_guest_action(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    vmid: str = Form(...),
    guest_type: str = Form("qemu"),
    guest_action: str = Form("reboot"),
):
    """Control a QEMU VM or LXC container directly on a Proxmox VE host via SSH/Agent (`qm`/`pct`)."""
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    clean_vmid = vmid.strip()
    gtype = guest_type.strip().lower()
    gact = guest_action.strip().lower()
    if not clean_vmid.isdigit() or gtype not in ("qemu", "lxc") or gact not in ("start", "reboot", "shutdown", "stop"):
        return _host_err_response(request, f"/hosts/{host_id}", "Invalid Proxmox guest or action.")
    cmd_bin = "/usr/sbin/qm" if gtype == "qemu" else "/usr/sbin/pct"
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return _host_err_response(request, f"/hosts/{host_id}", "Host not found or remote.")
        script = (
            f'if [ "$(id -u)" -eq 0 ]; then {cmd_bin} {gact} {clean_vmid}; '
            f'else sudo -n {cmd_bin} {gact} {clean_vmid}; fi'
        )
        label = f"PVE {gtype.upper()} {clean_vmid}: {gact.title()}"
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="script",
            job_name=label,
            config={"script": script},
            triggered_by=auth,
        )
        await record_audit(session, actor=auth, action=f"pve_guest_{gact}", target=host.hostname, summary=f"{gtype}/{clean_vmid}")
    return await _host_run_response(request, rt, run_id, host_id, label)


@router.post("/hosts/{host_id}/docker/action")
async def docker_container_action(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    container_name: str = Form(...),
    docker_action: str = Form("restart"),
):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    cname = container_name.strip()
    act = docker_action.strip().lower()
    if act not in ("restart", "start", "stop") or not _SAFE_CONTAINER_RE.match(cname):
        return _host_err_response(request, f"/hosts/{host_id}", "Invalid Docker container or action.")
    rt = get_runtime(request)
    label = f"Docker {act.title()}: {cname}"
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return _host_err_response(request, f"/hosts/{host_id}", "Host not found or remote.")
        script = (
            f"if docker ps -q >/dev/null 2>&1; then docker {act} '{cname}'; "
            f"else sudo -n docker {act} '{cname}'; fi"
        )
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="script",
            job_name=label,
            config={"script": script},
            triggered_by=auth,
        )
        await record_audit(session, actor=auth, action=f"docker_{act}", target=host.hostname, summary=cname)
    return await _host_run_response(request, rt, run_id, host_id, label)


@router.post("/hosts/{host_id}/docker/update-stack")
async def docker_update_stack(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    stack_name: str = Form(""),
    prune_dangling: str = Form(""),
):
    """Pull latest images and recreate one Docker Compose/Dockge stack or all stacks on a host."""
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    clean_stack = stack_name.strip()
    if clean_stack and not SAFE_STACK_NAME_RE.match(clean_stack):
        return _host_err_response(request, f"/hosts/{host_id}", "Invalid Docker stack name.")
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return _host_err_response(request, f"/hosts/{host_id}", "Host not found or remote.")
        if host.os_family != "linux":
            return _host_err_response(request, f"/hosts/{host_id}", "Docker Compose stack updates are supported on Linux hosts.")
        label = f"Docker Update Stack: {clean_stack}" if clean_stack else "Docker Update All Stacks"
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="docker_update",
            job_name=label,
            config={
                "stack_name": clean_stack,
                "skip_self_lux": not bool(clean_stack),
                "ignore_buildable": True,
                "remove_orphans": True,
                "prune_dangling_after": prune_dangling == "1",
                "rescan_after": True,
            },
            triggered_by=auth,
        )
        await record_audit(
            session,
            actor=auth,
            action="docker_update_stack",
            target=host.hostname,
            summary=clean_stack or "all stacks",
        )
    return await _host_run_response(request, rt, run_id, host_id, label)


@router.post("/hosts/{host_id}/cleanup")
async def trigger_host_cleanup(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    docker_prune: str = Form(""),
    docker_prune_all: str = Form(""),
    docker_prune_volumes: str = Form(""),
    kernel_cleanup: str = Form(""),
    journal_vacuum: str = Form(""),
    journal_max_size: str = Form("300M"),
    journal_max_age: str = Form("21d"),
):
    """Run hardened Linux system, Docker, kernel & journal cleanup on a single host."""
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return _host_err_response(request, f"/hosts/{host_id}", "Host not found or remote.")
        if host.os_family != "linux":
            return _host_err_response(request, f"/hosts/{host_id}", "Hardened system cleanup is supported on Linux hosts.")
        cfg = {
            "docker_prune": docker_prune == "1",
            "docker_prune_all": docker_prune == "1" and docker_prune_all == "1",
            "docker_prune_volumes": docker_prune == "1" and docker_prune_volumes == "1",
            "kernel_cleanup": kernel_cleanup == "1",
            "journal_vacuum": journal_vacuum == "1",
            "journal_max_size": journal_max_size.strip() or "300M",
            "journal_max_age": journal_max_age.strip() or "21d",
            "rescan_after": True,
        }
        if not (cfg["docker_prune"] or cfg["kernel_cleanup"] or cfg["journal_vacuum"]):
            return _host_err_response(request, f"/hosts/{host_id}", "Enable at least one cleanup step.")
        label = "Hardened System Cleanup"
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="system_cleanup",
            job_name=label,
            config=cfg,
            triggered_by=auth,
        )
        await record_audit(
            session,
            actor=auth,
            action="host_system_cleanup",
            target=host.hostname,
            summary=(
                f"docker={cfg['docker_prune']}(all={cfg['docker_prune_all']},vol={cfg['docker_prune_volumes']}) "
                f"kernel={cfg['kernel_cleanup']} journal={cfg['journal_vacuum']}"
            ),
        )
    return await _host_run_response(request, rt, run_id, host_id, label)


@router.post("/hosts/{host_id}/offboard/preview")
async def preview_host_offboard(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    remove_ssh_key: str = Form(""),
    remove_sudoers: str = Form(""),
    remove_firewall_rule: str = Form(""),
    remove_user: str = Form(""),
    remove_agent: str = Form(""),
    remove_openssh: str = Form(""),
    use_sudo: str = Form("1"),
    target_user: str = Form(""),
):
    """Return the exact copyable undo 1-liner for the currently checked offboarding options."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"ok": False, "error": "Authentication required."}, status_code=401)
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return JSONResponse({"ok": False, "error": "Host not found or remote."}, status_code=404)
        ctx = await _resolve_host_offboard_context(session, rt, host)
        uname = target_user.strip() or str(ctx["username"])
        protected = is_protected_user(host.os_family, uname)
        if host.os_family == "windows":
            cmd = build_windows_offboard_command(
                public_key=str(ctx["public_key"]),
                username=uname,
                service_name=str(ctx["service_name"]),
                remove_ssh_key=remove_ssh_key == "1",
                remove_firewall_rule=remove_firewall_rule == "1",
                remove_user=remove_user == "1",
                remove_agent=remove_agent == "1",
                remove_openssh=remove_openssh == "1",
                detached=False,
            )
        else:
            cmd = build_linux_offboard_command(
                public_key=str(ctx["public_key"]),
                username=uname,
                service_name=str(ctx["service_name"]),
                remove_ssh_key=remove_ssh_key == "1",
                remove_sudoers=remove_sudoers == "1",
                remove_user=remove_user == "1",
                remove_agent=remove_agent == "1",
                remove_openssh=remove_openssh == "1",
                use_sudo=use_sudo == "1",
                detached=False,
            )
        return JSONResponse({"ok": True, "command": cmd, "is_protected_user": protected})


@router.post("/hosts/{host_id}/offboard")
async def execute_host_offboard(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    remove_ssh_key: str = Form(""),
    remove_sudoers: str = Form(""),
    remove_firewall_rule: str = Form(""),
    remove_user: str = Form(""),
    remove_agent: str = Form(""),
    remove_openssh: str = Form(""),
    delete_from_lux: str = Form(""),
    target_user: str = Form(""),
):
    """Execute remote client offboarding over SSH/Agent with granular options, optionally deleting host from Lux."""
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    do_key = remove_ssh_key == "1"
    do_sudoers = remove_sudoers == "1"
    do_fw = remove_firewall_rule == "1"
    do_user = remove_user == "1"
    do_agent = remove_agent == "1"
    do_sshd = remove_openssh == "1"
    do_delete = delete_from_lux == "1"

    has_remote_steps = do_key or do_sudoers or do_fw or do_user or do_agent or do_sshd
    if not has_remote_steps and not do_delete:
        return _host_err_response(request, f"/hosts/{host_id}", "Select at least one removal option.")

    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host or host.remote_instance_id is not None:
            return _host_err_response(request, f"/hosts/{host_id}", "Host not found or remote.")

        if not has_remote_steps and do_delete:
            hname = host.hostname
            await rt.agent_gateway.disconnect(host.id)
            await session.delete(host)
            await session.commit()
            await record_audit(session, actor=auth, action="host_deleted", target=hname)
            if _wants_json(request):
                return JSONResponse({"ok": True, "deleted_only": True, "redirect_after": f"/assets?ok={quote_plus(f'Host {hname} removed.')}"})
            return RedirectResponse(url=f"/assets?ok={quote_plus(f'Host {hname} removed.')}", status_code=303)

        ctx = await _resolve_host_offboard_context(session, rt, host)
        uname = target_user.strip() or str(ctx["username"])
        # Detach whenever removing the active transport (agent service, sshd, user account, or sudoers)
        needs_detach = do_agent or do_sshd or do_user or do_sudoers
        effective_transport = rt.orchestrator._pick_transport(host)

        if host.os_family == "windows":
            script = build_windows_offboard_command(
                public_key=str(ctx["public_key"]),
                username=uname,
                service_name=str(ctx["service_name"]),
                remove_ssh_key=do_key,
                remove_firewall_rule=do_fw,
                remove_user=do_user,
                remove_agent=do_agent,
                remove_openssh=do_sshd,
                detached=needs_detach,
            )
        else:
            script = build_linux_offboard_command(
                public_key=str(ctx["public_key"]),
                username=uname,
                service_name=str(ctx["service_name"]),
                remove_ssh_key=do_key,
                remove_sudoers=do_sudoers,
                remove_user=do_user,
                remove_agent=do_agent,
                remove_openssh=do_sshd,
                use_sudo=(effective_transport != "agent"),
                detached=needs_detach,
                non_interactive=True,
            )

        label = f"Offboard Client: {host.hostname}"
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="offboard",
            job_name=label,
            config={
                "script": script,
                "delete_host_on_success": do_delete,
                "revoke_agent_on_success": do_agent,
            },
            triggered_by=auth,
        )
        await record_audit(
            session,
            actor=auth,
            action="host_offboard",
            target=host.hostname,
            summary=(
                f"key={do_key} sudoers={do_sudoers} fw={do_fw} user={do_user} "
                f"agent={do_agent} sshd={do_sshd} delete={do_delete}"
            ),
        )
    redir = f"/assets?ok={quote_plus('Client offboarding completed.')}" if do_delete else ""
    return await _host_run_response(request, rt, run_id, host_id, label, redirect_after=redir)


@router.post("/hosts/{host_id}/exec")
async def exec_host_command(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    script: str = Form(...),
    label: str = Form(""),
):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    cmd = script.strip()
    if not cmd:
        return _host_err_response(request, f"/hosts/{host_id}", "Enter a command to execute.")
    rt = get_runtime(request)
    job_label = label.strip()[:100] or "Quick Command"
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host:
            return _host_err_response(request, "/assets", "Host not found.", status_code=404)
        try:
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=[host_id],
                job_type="script",
                job_name=job_label,
                config={"script": cmd},
                triggered_by=auth,
            )
        except ValueError as exc:
            return _host_err_response(request, f"/hosts/{host_id}", str(exc))
        cmd_preview = " ".join(cmd.splitlines())[:180]
        await record_audit(
            session,
            actor=auth,
            action="host_quick_exec",
            target=host.hostname,
            summary=f"{job_label}: {cmd_preview}",
        )
    return await _host_run_response(request, rt, run_id, host_id, job_label)


@router.post("/hosts/{host_id}/service/restart")
async def restart_host_service(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    service_name: str = Form(...),
):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    svc = service_name.strip()
    if not _SAFE_SERVICE_RE.match(svc):
        return _host_err_response(request, f"/hosts/{host_id}", "Invalid service name.")
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if not host:
            raise HTTPException(status_code=404, detail="Host not found.")
        script = (
            f"Restart-Service -Name '{svc}' -Force; (Get-Service -Name '{svc}').Status"
            if host.os_family == "windows"
            else f'if [ "$(id -u)" -eq 0 ]; then systemctl restart -- \'{svc}\'; else sudo -n systemctl restart -- \'{svc}\'; fi && systemctl is-active -- \'{svc}\''
        )
        host_name = host.hostname
    label = f"Restart Service: {svc}"
    run_id = await rt.orchestrator.create_and_start_run(
        host_ids=[host_id],
        job_type="script",
        job_name=label,
        config={"script": script},
        triggered_by=auth,
    )
    async with rt.session_factory() as session:
        await record_audit(session, actor=auth, action="host_service_restart", target=host_name, summary=f"service={svc} run={run_id[:8]}")
    return await _host_run_response(request, rt, run_id, host_id, label)


@router.post("/hosts/{host_id}/repin-key")
async def repin_host_key(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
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
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id], job_type="inventory", job_name="Inventory Scan", triggered_by=auth
        )
    except ValueError as exc:
        return _host_err_response(request, "/assets", str(exc))
    async with rt.session_factory() as session:
        h = await session.get(Host, host_id)
        await record_audit(session, actor=auth, action="host_scan", target=h.hostname if h else host_id, summary=f"run={run_id[:8]}")
    return await _host_run_response(request, rt, run_id, host_id, "Inventory Scan")


@router.post("/hosts/{host_id}/update")
async def trigger_host_update(
    request: Request,
    host_id: str,
    csrf_token: str = Form(...),
    snapshot_before_run: str = Form(""),
    reboot_policy: str = Form("never"),
):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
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
        return _host_err_response(request, "/assets", str(exc))
    async with rt.session_factory() as session:
        h = await session.get(Host, host_id)
        await record_audit(
            session,
            actor=auth,
            action="host_update",
            target=h.hostname if h else host_id,
            summary=f"run={run_id[:8]} snapshot={snapshot_before_run == '1'} reboot={reboot_policy}",
        )
    return await _host_run_response(request, rt, run_id, host_id, "OS Patch Update")


@router.post("/hosts/{host_id}/reboot")
async def trigger_host_reboot(request: Request, host_id: str, csrf_token: str = Form(...)):
    auth = _require_auth_or_json(request)
    if not isinstance(auth, str):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[host_id],
            job_type="reboot",
            job_name="Host Reboot",
            config={"verify_after_reboot": True, "reboot_initial_delay": 15},
            triggered_by=auth,
        )
    except ValueError as exc:
        return _host_err_response(request, f"/hosts/{host_id}", str(exc))
    async with rt.session_factory() as session:
        h = await session.get(Host, host_id)
        await record_audit(session, actor=auth, action="host_reboot", target=h.hostname if h else host_id, summary=f"run={run_id[:8]}")
    return await _host_run_response(request, rt, run_id, host_id, "Host Reboot")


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
    require_role(request, ("admin", "operator"))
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
                cmd, args = "/bin/sh", [
                    "-c",
                    "if command -v ufw >/dev/null 2>&1; then ufw allow 22/tcp; "
                    "elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --add-service=ssh --permanent && firewall-cmd --reload; "
                    "else true; fi",
                ]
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
            cmd_summary = f" cmd={custom_command.strip()[:200]}" if action == "custom" else ""
            await record_audit(
                session,
                actor=auth,
                action="proxmox_breakglass",
                target=host.hostname,
                summary=f"action={action} exit={res['exitcode']}{cmd_summary}",
            )
            bg_key = rt.one_time_secrets.put({"kind": "breakglass", "output": out_txt}, owner=auth)
            return RedirectResponse(
                url=f"/hosts/{host_id}?ok={quote_plus('Guest-exec completed.')}&bg_key={quote_plus(bg_key)}#host-proxmox",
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
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        host = await session.get(Host, host_id)
        if host:
            name = host.hostname
            await rt.agent_gateway.disconnect(host.id)
            await session.delete(host)
            await session.commit()
            await record_audit(session, actor=auth, action="host_deleted", target=name)
    return RedirectResponse(url=f"/assets?ok={quote_plus('Host removed.')}", status_code=303)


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
        writer.writerow([
            _csv_safe(inst_name),
            _csv_safe(host.hostname),
            _csv_safe(host.os_family),
            _csv_safe(sw.name),
            _csv_safe(sw.version),
            _csv_safe(sw.publisher),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=fleet-software.csv"},
    )
