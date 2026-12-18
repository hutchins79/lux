"""Web UI runtime dependencies, templates, auth, CSRF, and branding context injection."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import secrets
import socket
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from lux import __version__
from lux.branding.service import THEME_PRESETS, BrandingConfig, load_branding
from lux.config import Settings
from lux.db.models import (
    AppSetting,
    AuditEvent,
    Host,
    JobTemplate,
    PendingApproval,
    RemoteInstance,
    User,
)
from lux.runners.orchestrator import JobOrchestrator
from lux.scheduler.cron import BackgroundScheduler
from lux.security.auth import LoginRateLimiter, OneTimeSecretStore, SessionSigner, hash_password
from lux.security.vault import SecretVault, generate_master_key
from lux.transport.agent_hub import AgentGateway

log = logging.getLogger("lux.deps")

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

SERVER_TYPES: list[tuple[str, str]] = [
    ("server", "General Server"),
    ("workstation", "Workstation / PC"),
    ("vm", "Virtual Machine"),
    ("docker", "Docker Host"),
    ("proxmox", "Proxmox VE"),
    ("nas", "NAS / Storage"),
    ("network", "Network / Appliance"),
    ("database", "Database Server"),
    ("web", "Web / App Server"),
]
SERVER_TYPE_LABELS: dict[str, str] = dict(SERVER_TYPES)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _human_bytes(num: int | float | None) -> str:
    if not num:
        return "0 B"
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} PB"


def _human_uptime(sec: int | None) -> str:
    if not sec:
        return "—"
    days, rem = divmod(int(sec), 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _human_ago(dt: datetime | None) -> str:
    if not dt:
        return "never"
    ref = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    secs = max(0, int((datetime.now(UTC) - ref).total_seconds()))
    if secs < 60:
        return "just now"
    mins = secs // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    return f"{days}d ago"


templates.env.filters["human_bytes"] = _human_bytes
templates.env.filters["human_uptime"] = _human_uptime
templates.env.filters["human_ago"] = _human_ago


@dataclass
class AppRuntime:
    settings: Settings
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    vault: SecretVault
    signer: SessionSigner
    rate_limiter: LoginRateLimiter
    one_time_secrets: OneTimeSecretStore
    agent_gateway: AgentGateway
    orchestrator: JobOrchestrator
    scheduler: BackgroundScheduler | None = None
    master_key_on_data_volume: bool = False


def build_runtime(settings: Settings, engine: AsyncEngine, session_factory: async_sessionmaker[AsyncSession]) -> AppRuntime:
    master_key = settings.master_key.strip()
    master_key_on_data_volume = False
    if (not master_key or master_key.startswith("CHANGE_ME")) and settings.master_key_file.strip():
        kf = Path(settings.master_key_file.strip())
        if kf.is_file():
            master_key = kf.read_text(encoding="utf-8").strip()
    if not master_key or master_key.startswith("CHANGE_ME"):
        # Persist an auto-generated master key in data dir for frictionless first boot if env/secret file omitted
        key_file = settings.data_dir / ".master.key"
        settings.ensure_directories()
        if key_file.is_file():
            master_key = key_file.read_text(encoding="utf-8").strip()
        else:
            master_key = generate_master_key()
            key_file.write_text(master_key, encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        master_key_on_data_volume = True
        log.warning(
            "SECURITY WARNING: Master key is stored on the data volume (%s) alongside lux.db. "
            "Move it into LUX_MASTER_KEY or LUX_MASTER_KEY_FILE (Docker secret) for encryption-at-rest separation.",
            key_file,
        )

    vault = SecretVault(master_key)
    session_secret = settings.session_secret.strip() or vault.derived_session_secret
    signer = SessionSigner(session_secret)
    agent_gateway = AgentGateway()
    orchestrator = JobOrchestrator(session_factory, settings, vault, agent_gateway)

    return AppRuntime(
        settings=settings,
        engine=engine,
        session_factory=session_factory,
        vault=vault,
        signer=signer,
        rate_limiter=LoginRateLimiter(),
        one_time_secrets=OneTimeSecretStore(),
        agent_gateway=agent_gateway,
        orchestrator=orchestrator,
        master_key_on_data_volume=master_key_on_data_volume,
    )


async def ensure_initial_admin_password(session: AsyncSession, settings: Settings) -> None:
    row = await session.get(AppSetting, "admin_password_hash")
    if row and row.value:
        pw_hash = row.value
    else:
        initial = settings.admin_password.strip()
        generated = False
        if not initial or initial.startswith("CHANGE_ME"):
            initial = secrets.token_urlsafe(15)
            generated = True
            log.warning(
                "======================================================================"
            )
            log.warning(
                "SECURITY: LUX_ADMIN_PASSWORD was unset/placeholder. Generated initial "
                "admin password: %s  (change immediately in Settings -> System)",
                initial,
            )
            log.warning(
                "======================================================================"
            )
        pw_hash = hash_password(initial)
        session.add(AppSetting(key="admin_password_hash", value=pw_hash))
        if generated:
            flag = await session.get(AppSetting, "admin_password_needs_change")
            if flag:
                flag.value = "true"
            else:
                session.add(AppSetting(key="admin_password_needs_change", value="true"))

    # Ensure matching default 'admin' row exists in multi-user RBAC table
    admin_user = (await session.execute(select(User).where(User.username == "admin"))).scalar_one_or_none()
    if not admin_user:
        session.add(
            User(
                username="admin",
                display_name="Administrator",
                password_hash=pw_hash,
                role="admin",
                is_active=True,
            )
        )
    await session.commit()


STARTER_TEMPLATES: list[dict[str, Any]] = [
    {
        "name": "Fleet Inventory Scan",
        "description": "Collect hardware, OS build, pending updates, installed software, security posture, and custom facts.",
        "job_type": "inventory",
        "os_filter": "any",
        "rollout_strategy": "parallel",
        "max_concurrency": 6,
        "snapshot_before_run": False,
        "config": {},
    },
    {
        "name": "Windows Updates + USO Refresh",
        "description": "Install pending Windows Updates via SYSTEM trampoline and refresh Settings -> Windows Update UI.",
        "job_type": "os_update",
        "os_filter": "windows",
        "rollout_strategy": "canary",
        "max_concurrency": 4,
        "snapshot_before_run": True,
        "config": {"reboot_policy": "never", "uso_refresh": True, "verify_after_reboot": True},
    },
    {
        "name": "Linux Security Updates",
        "description": "Apply unattended security updates via apt/dnf/yum/apk without rebooting.",
        "job_type": "os_update",
        "os_filter": "linux",
        "rollout_strategy": "canary",
        "max_concurrency": 4,
        "snapshot_before_run": True,
        "config": {"reboot_policy": "never", "security_only": True, "verify_after_reboot": True},
    },
    {
        "name": "Disk & Service Health Check",
        "description": "Quick cross-platform health check reporting hostname, uptime, and free disk space.",
        "job_type": "script",
        "os_filter": "any",
        "rollout_strategy": "parallel",
        "max_concurrency": 8,
        "snapshot_before_run": False,
        "config": {"script": "hostname; df -h 2>/dev/null || Get-Volume"},
    },
]

STARTER_TEMPLATES_V030: list[dict[str, Any]] = [
    {
        "name": "Update Docker Compose Stacks",
        "description": "Pull latest images (--ignore-buildable) and recreate Compose/Dockge stacks (auto-skips Lux's own stack).",
        "job_type": "docker_update",
        "os_filter": "linux",
        "rollout_strategy": "serial",
        "max_concurrency": 2,
        "snapshot_before_run": False,
        "config": {
            "skip_self_lux": True,
            "ignore_buildable": True,
            "remove_orphans": True,
            "prune_dangling_after": False,
            "rescan_after": True,
        },
    },
    {
        "name": "Hardened Linux & Kernel Cleanup",
        "description": "Safe Docker prune (no -a), keep running + 2 newest kernels, protect metapackages, refresh bootloader, vacuum journals.",
        "job_type": "system_cleanup",
        "os_filter": "linux",
        "rollout_strategy": "parallel",
        "max_concurrency": 4,
        "snapshot_before_run": False,
        "config": {
            "docker_prune": True,
            "docker_prune_all": False,
            "docker_prune_volumes": False,
            "kernel_cleanup": True,
            "journal_vacuum": True,
            "journal_max_size": "300M",
            "journal_max_age": "21d",
            "rescan_after": True,
        },
    },
]


async def ensure_starter_templates(session: AsyncSession) -> None:
    """Seed helpful built-in job templates once per release without re-adding user-deleted ones."""
    existing_names: set[str] | None = None
    changed = False

    for marker_key, batch in (
        ("starter_templates_seeded", STARTER_TEMPLATES),
        ("starter_templates_v030_seeded", STARTER_TEMPLATES_V030),
    ):
        marker = await session.get(AppSetting, marker_key)
        if marker and marker.value == "true":
            continue
        if existing_names is None:
            existing_names = {n for (n,) in (await session.execute(select(JobTemplate.name))).all()}
        for tpl in batch:
            if tpl["name"] not in existing_names:
                session.add(JobTemplate(**tpl))
                existing_names.add(tpl["name"])
        if marker:
            marker.value = "true"
        else:
            session.add(AppSetting(key=marker_key, value="true"))
        changed = True

    if changed:
        await session.commit()


_BLOCKED_OUTBOUND_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "169.254.170.2"})


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified)


def sanitize_outbound_url(raw: str, *, allow_empty: bool = False) -> str:
    """Validate an outbound http(s) URL, rejecting control chars, cloud metadata, and link-local/decimal IP tricks."""
    val = (raw or "").strip()
    if not val:
        if allow_empty:
            return ""
        raise ValueError("URL is required.")
    if any(c in val for c in ("\r", "\n", "\x00")):
        raise ValueError("URL contains illegal control characters.")
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a valid hostname.")
    host = parsed.hostname.lower().strip("[]")
    if host in _BLOCKED_OUTBOUND_HOSTS:
        raise ValueError("URL target host is not permitted.")
    # Reject raw IP literals (including IPv4-mapped IPv6 and integer-encoded IPv4 like 2852039166)
    try:
        ip_val = ipaddress.ip_address(int(host)) if host.isdigit() else ipaddress.ip_address(host)
        if _is_blocked_ip(ip_val):
            raise ValueError("URL target IP range is not permitted.")
    except ValueError as exc:
        if "not permitted" in str(exc):
            raise
    # Best-effort DNS check for link-local metadata aliases (without blocking unresolvable internal names)
    try:
        for info in socket.getaddrinfo(host, None):
            resolved_ip = ipaddress.ip_address(info[4][0])
            if _is_blocked_ip(resolved_ip):
                raise ValueError("URL target resolves to a non-permitted link-local/metadata IP.")
    except ValueError:
        raise
    except OSError:
        pass
    return val.rstrip("/")


def is_trusted_proxy_ip(client_ip: str | None, cidrs_csv: str) -> bool:
    """Return True only when client_ip matches a configured trusted_proxy_cidrs entry (fail-closed if empty)."""
    if not client_ip or not (cidrs_csv or "").strip():
        return False
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    for part in cidrs_csv.split(","):
        tok = part.strip()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
            if addr.version == net.version and addr in net:
                return True
        except ValueError:
            continue
    return False


def get_runtime(request: Request) -> AppRuntime:
    return request.app.state.runtime


def get_current_user_info(request: Request) -> tuple[str, str] | None:
    if hasattr(request.state, "lux_auth"):
        return request.state.lux_auth
    rt = get_runtime(request)
    cookie = request.cookies.get("lux_session")
    return rt.signer.verify_session_cookie_full(cookie)


def get_current_admin(request: Request) -> str | None:
    info = get_current_user_info(request)
    return info[0] if info else None


def get_current_role(request: Request) -> str:
    info = get_current_user_info(request)
    return info[1] if info else "viewer"


def require_admin_or_redirect(request: Request) -> str | RedirectResponse:
    info = get_current_user_info(request)
    if not info:
        return RedirectResponse(url="/login", status_code=303)
    return info[0]


def require_role(request: Request, allowed: tuple[str, ...] = ("admin", "operator")) -> None:
    role = get_current_role(request)
    if role not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Role '{role}' does not have permission for this action (requires {', '.join(allowed)}).",
        )


def csrf_marker_for(request: Request, username: str) -> str:
    cookie = request.cookies.get("lux_session") or f"sso:{username}"
    return hashlib.sha256(cookie.encode("utf-8")).hexdigest()[:32]


def require_csrf(request: Request, form_token: str | None, username: str) -> None:
    rt = get_runtime(request)
    if not rt.signer.verify_csrf_token(form_token, csrf_marker_for(request, username)):
        raise HTTPException(status_code=403, detail="Invalid or expired CSRF token.")


async def record_audit(
    session: AsyncSession,
    *,
    actor: str,
    action: str,
    target: str = "",
    status: str = "ok",
    summary: str = "",
) -> None:
    session.add(AuditEvent(actor=actor, action=action, target=target, status=status, summary=summary))
    await session.commit()


async def render_page(
    request: Request,
    session: AsyncSession,
    template_name: str,
    context: dict[str, Any],
    *,
    active_nav: str = "fleet",
    username: str = "admin",
):
    rt = get_runtime(request)
    branding: BrandingConfig = await load_branding(session, rt.settings)
    pending_approvals = (
        await session.execute(select(func.count(PendingApproval.id)).where(PendingApproval.status == "pending"))
    ).scalar_one()
    discovered_count = (
        await session.execute(select(func.count(Host.id)).where(Host.status == "discovered"))
    ).scalar_one()
    instances = (await session.execute(select(RemoteInstance).order_by(RemoteInstance.name))).scalars().all()
    role = get_current_role(request) if username else ""

    security_warnings: list[str] = []
    if role == "admin":
        pw_flag = await session.get(AppSetting, "admin_password_needs_change")
        if pw_flag and pw_flag.value == "true":
            security_warnings.append(
                "Initial auto-generated admin password is still active — change it in Settings -> System."
            )
        if rt.master_key_on_data_volume:
            security_warnings.append(
                "Master key is stored on /data/.master.key alongside lux.db — move to LUX_MASTER_KEY or LUX_MASTER_KEY_FILE."
            )
        if rt.settings.trusted_auth_header.strip() and not rt.settings.trusted_proxy_cidrs.strip():
            security_warnings.append(
                "LUX_TRUSTED_AUTH_HEADER is set without LUX_TRUSTED_PROXY_CIDRS — SSO header auth is disabled (fail-closed)."
            )

    base_ctx = {
        "request": request,
        "version": __version__,
        "branding": branding,
        "theme_presets": THEME_PRESETS,
        "server_types": SERVER_TYPES,
        "server_type_labels": SERVER_TYPE_LABELS,
        "active_nav": active_nav,
        "username": username,
        "user_role": role,
        "security_warnings": security_warnings,
        "csrf_token": rt.signer.create_csrf_token(csrf_marker_for(request, username)),
        "pending_approvals_count": pending_approvals,
        "discovered_count": discovered_count,
        "remote_instances": instances,
        "flash_ok": request.query_params.get("ok", ""),
        "flash_err": request.query_params.get("err", ""),
    }
    base_ctx.update(context)
    return templates.TemplateResponse(request=request, name=template_name, context=base_ctx)


def effective_public_url(request: Request, settings: Settings) -> str:
    """Return configured public_url, falling back to browser request base_url if public_url is still localhost."""
    raw = (settings.public_url or "").strip().rstrip("/")
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
    except Exception:
        host = ""
    if not raw or host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        req_base = str(request.base_url).strip().rstrip("/")
        if req_base:
            return req_base
    return raw or str(request.base_url).strip().rstrip("/")


async def build_approval_payload(
    session: AsyncSession,
    *,
    host_ids: list[str],
    job_type: str = "",
    config: dict[str, Any] | None = None,
    template: JobTemplate | None = None,
) -> dict[str, Any]:
    """Snapshot target hostnames and exact template/config parameters at approval-request time (B9)."""
    rows = (
        await session.execute(select(Host.id, Host.hostname).where(Host.id.in_(host_ids)))
    ).all() if host_ids else []
    name_map = {hid: hname for hid, hname in rows}
    host_names = [name_map.get(hid, hid[:8]) for hid in host_ids]
    payload: dict[str, Any] = {
        "host_ids": list(host_ids),
        "host_names": host_names,
        "job_type": template.job_type if template else (job_type or "inventory"),
        "config": dict(template.config or {}) if template else dict(config or {}),
    }
    if template is not None:
        payload["template_name"] = template.name
        payload["template_snapshot"] = {
            "id": template.id,
            "name": template.name,
            "job_type": template.job_type,
            "os_filter": template.os_filter,
            "rollout_strategy": template.rollout_strategy,
            "max_concurrency": template.max_concurrency,
            "snapshot_before_run": bool(template.snapshot_before_run),
            "snapshot_retention": int(template.snapshot_retention or 2),
            "config": dict(template.config or {}),
            "captured_at": datetime.now(UTC).isoformat(),
        }
    return payload
