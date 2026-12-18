"""Web UI routes for Settings Hub: Appearance, Instances, Credentials, Alerts, AI Portal, System."""

from __future__ import annotations

import asyncio
import base64
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote_plus

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from sqlalchemy import select, update
from starlette.background import BackgroundTask

from lux.branding.service import (
    ALLOWED_THEMES,
    HEX_COLOR_RE,
    THEME_PRESETS,
    load_branding,
    sanitize_http_url,
    save_branding_asset,
    save_branding_settings,
)
from lux.db.models import (
    AgentEnrollment,
    AlertChannel,
    ApiToken,
    AppSetting,
    AuditEvent,
    Credential,
    CustomProbe,
    Host,
    JobTemplate,
    Network,
    PendingApproval,
    RemoteInstance,
    User,
)
from lux.db.session import hot_backup_sqlite
from lux.notifications.dispatcher import (
    ALERT_CHANNEL_KINDS,
    ALERT_EVENT_CATALOG,
    build_fleet_digest_report,
    decrypt_channel_secrets,
    notify_event,
    send_via_config,
    summarize_channel_target,
    test_alert_channel,
)
from lux.runners.offboard import (
    build_agent_uninstall_linux,
    build_agent_uninstall_windows,
    build_linux_offboard_command,
    build_windows_offboard_command,
    is_protected_user,
)
from lux.scheduler.cron import compute_next_run
from lux.security.auth import (
    VALID_API_SCOPES,
    generate_prefixed_token,
    hash_password,
    verify_password_constant_time,
)
from lux.security.vault import compute_ssh_public_key_fingerprint, generate_ed25519_keypair
from lux.transport.agent_hub import build_agent_install_linux, build_agent_install_windows
from lux.transport.federation import pull_remote_instance
from lux.transport.ssh_client import (
    build_linux_install_sudo_cmd,
    build_linux_openssh_bootstrap,
    build_windows_openssh_bootstrap,
)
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


async def _upsert_setting(session, key: str, value: str) -> None:
    row = await session.get(AppSetting, key)
    if row:
        row.value = value
    else:
        session.add(AppSetting(key=key, value=value))


@router.get("/settings")
async def settings_page(request: Request, tab: str = "appearance", reveal: str = ""):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    rt = get_runtime(request)

    # Support backwards-compatible tab=branding link -> appearance
    if tab == "branding":
        tab = "appearance"

    async with rt.session_factory() as session:
        credentials = (await session.execute(select(Credential).order_by(Credential.name))).scalars().all()
        enrollments = (
            await session.execute(select(AgentEnrollment).order_by(AgentEnrollment.created_at.desc()))
        ).scalars().all()
        networks = (await session.execute(select(Network).order_by(Network.name))).scalars().all()
        instances = (await session.execute(select(RemoteInstance).order_by(RemoteInstance.name))).scalars().all()
        alert_channels = (await session.execute(select(AlertChannel).order_by(AlertChannel.name))).scalars().all()
        custom_probes = (await session.execute(select(CustomProbe).order_by(CustomProbe.name))).scalars().all()
        users = (await session.execute(select(User).order_by(User.username))).scalars().all()
        api_tokens = (await session.execute(select(ApiToken).order_by(ApiToken.created_at.desc()))).scalars().all()
        approvals = (
            await session.execute(select(PendingApproval).order_by(PendingApproval.created_at.desc()).limit(30))
        ).scalars().all()
        audit_rows = (
            await session.execute(select(AuditEvent).order_by(AuditEvent.timestamp.desc()).limit(60))
        ).scalars().all()
        def_win = await session.get(AppSetting, "default_windows_credential_id")
        def_lnx = await session.get(AppSetting, "default_linux_credential_id")

        async def _get_set(key: str, default: str = "") -> str:
            r = await session.get(AppSetting, key)
            return r.value if r and r.value is not None else default

        spoke_cfg = {
            "enabled": (await _get_set("spoke_hub_enabled", "false")) == "true",
            "hub_url": await _get_set("spoke_hub_url", ""),
            "verify_tls": (await _get_set("spoke_hub_verify_tls", "true")) != "false",
            "has_token": bool(await _get_set("spoke_hub_token_enc", "")),
            "last_push_at": await _get_set("spoke_last_push_at", ""),
            "last_error": await _get_set("spoke_last_error", ""),
        }
        digest_cfg = {
            "enabled": (await _get_set("digest_enabled", "false")) == "true",
            "cron": await _get_set("digest_cron", "0 8 * * 1"),
            "last_sent_at": await _get_set("digest_last_sent_at", ""),
        }

        onboarding_scripts: dict[str, dict[str, str]] = {}
        for c in credentials:
            if c.kind == "ssh_key" and c.public_key:
                uname = c.username or "root"
                protected = is_protected_user("linux", uname)
                onboarding_scripts[c.id] = {
                    "windows": build_windows_openssh_bootstrap(c.public_key),
                    "linux": build_linux_openssh_bootstrap(c.public_key, username=uname, use_sudo=True),
                    "linux_nosudo": build_linux_openssh_bootstrap(c.public_key, username=uname, use_sudo=False),
                    "linux_sudo_install": build_linux_install_sudo_cmd(uname) if uname != "root" else "",
                    "windows_undo": build_windows_offboard_command(
                        public_key=c.public_key,
                        username=uname,
                        remove_ssh_key=True,
                        remove_firewall_rule=True,
                    ),
                    "linux_undo": build_linux_offboard_command(
                        public_key=c.public_key,
                        username=uname,
                        remove_ssh_key=True,
                        remove_sudoers=not protected,
                        use_sudo=True,
                    ),
                    "linux_undo_nosudo": build_linux_offboard_command(
                        public_key=c.public_key,
                        username=uname,
                        remove_ssh_key=True,
                        remove_sudoers=not protected,
                        use_sudo=False,
                    ),
                }

        alert_rows = [
            {
                "id": ch.id,
                "name": ch.name,
                "kind": ch.kind,
                "kind_label": ALERT_CHANNEL_KINDS.get(ch.kind, ch.kind.title()),
                "is_enabled": ch.is_enabled,
                "target": summarize_channel_target(ch),
                "config": ch.config or {},
                "events": ch.events or [],
                "quiet_hours_start": ch.quiet_hours_start or "",
                "quiet_hours_end": ch.quiet_hours_end or "",
                "quiet_hours_tz": ch.quiet_hours_tz or rt.settings.default_timezone,
                "has_secrets": bool(ch.encrypted_secrets),
                "last_test_status": ch.last_test_status,
                "last_tested_at": ch.last_tested_at,
            }
            for ch in alert_channels
        ]

        branding_cfg = await load_branding(session, rt.settings)
        revealed = rt.one_time_secrets.pop(reveal, owner=auth) if reveal else None
        agent_install_win = ""
        agent_install_linux = ""
        agent_install_linux_nosudo = ""
        pub_url = effective_public_url(request, rt.settings)
        if revealed and revealed.get("kind") == "enrollment":
            dl_dir = rt.settings.downloads_dir
            agent_install_win = build_agent_install_windows(pub_url, revealed["token"], branding_cfg, downloads_dir=dl_dir)
            agent_install_linux = build_agent_install_linux(pub_url, revealed["token"], branding_cfg, use_sudo=True, downloads_dir=dl_dir)
            agent_install_linux_nosudo = build_agent_install_linux(pub_url, revealed["token"], branding_cfg, use_sudo=False, downloads_dir=dl_dir)
        agent_uninstall_win = build_agent_uninstall_windows(branding_cfg.agent_service_name)
        agent_uninstall_linux = build_agent_uninstall_linux(branding_cfg.agent_service_name, use_sudo=True)
        agent_uninstall_linux_nosudo = build_agent_uninstall_linux(branding_cfg.agent_service_name, use_sudo=False)
        available_binaries = sorted(
            [p.name for p in rt.settings.downloads_dir.glob("lux-agent*")]
            if rt.settings.downloads_dir.exists()
            else []
        )

        # Enrich approvals with resolved hostnames, config previews & template-drift checks (B9)
        all_tpl_rows = (await session.execute(select(JobTemplate))).scalars().all()
        tpl_by_name = {t.name: t for t in all_tpl_rows}
        tpl_by_id = {t.id: t for t in all_tpl_rows}
        appr_host_ids: set[str] = set()
        for a in approvals:
            for hid in (a.payload or {}).get("host_ids") or []:
                appr_host_ids.add(str(hid))
        host_name_lookup: dict[str, str] = {}
        if appr_host_ids:
            for hid, hname in (
                await session.execute(select(Host.id, Host.hostname).where(Host.id.in_(appr_host_ids)))
            ).all():
                host_name_lookup[hid] = hname

        approval_views: list[dict[str, object]] = []
        for a in approvals:
            p = dict(a.payload or {})
            hids = [str(x) for x in (p.get("host_ids") or [])]
            hnames = list(p.get("host_names") or [host_name_lookup.get(x, x[:8]) for x in hids])
            tsnap = p.get("template_snapshot") if isinstance(p.get("template_snapshot"), dict) else None
            tpl_modified = False
            if tsnap:
                cur_tpl = tpl_by_id.get(str(tsnap.get("id") or "")) or tpl_by_name.get(str(tsnap.get("name") or ""))
                if cur_tpl is None:
                    tpl_modified = True
                elif (cur_tpl.config or {}) != (tsnap.get("config") or {}) or cur_tpl.job_type != tsnap.get("job_type"):
                    tpl_modified = True
            eff_cfg = (tsnap.get("config") if tsnap else p.get("config")) or {}
            approval_views.append(
                {
                    "row": a,
                    "host_names": hnames,
                    "template_name": str(p.get("template_name") or (tsnap.get("name") if tsnap else "")),
                    "job_type": str((tsnap.get("job_type") if tsnap else p.get("job_type")) or a.action),
                    "rollout_strategy": str(tsnap.get("rollout_strategy") if tsnap else "parallel"),
                    "script": str(eff_cfg.get("script") or ""),
                    "config": eff_cfg,
                    "has_snapshot": bool(tsnap),
                    "template_modified": tpl_modified,
                }
            )

        # Compact Security & Health summary strip (#93)
        agent_hosts = (
            await session.execute(
                select(Host.agent_version, Host.agent_online).where(
                    Host.remote_instance_id.is_(None),
                    Host.agent_token_hash.is_not(None),
                )
            )
        ).all()
        from lux import __version__ as _lux_ver

        agents_total = len(agent_hosts)
        agents_online = sum(1 for _, on in agent_hosts if on)
        agents_outdated = sum(1 for ver, _ in agent_hosts if ver and ver != _lux_ver)
        pw_needs_change = (await _get_set("admin_password_needs_change", "false")) == "true"
        security_health = {
            "master_key_isolated": not rt.master_key_on_data_volume,
            "password_ok": not pw_needs_change,
            "openapi_disabled": not rt.settings.enable_openapi,
            "agents_total": agents_total,
            "agents_online": agents_online,
            "agents_outdated": agents_outdated,
            "pending_approvals": sum(1 for a in approvals if a.status == "pending"),
            "server_version": _lux_ver,
        }

        return await render_page(
            request,
            session,
            "settings.html",
            {
                "active_tab": tab,
                "credentials": credentials,
                "enrollments": enrollments,
                "networks": networks,
                "available_binaries": available_binaries,
                "agent_install_win": agent_install_win,
                "agent_install_linux": agent_install_linux,
                "agent_install_linux_nosudo": agent_install_linux_nosudo,
                "agent_uninstall_win": agent_uninstall_win,
                "agent_uninstall_linux": agent_uninstall_linux,
                "agent_uninstall_linux_nosudo": agent_uninstall_linux_nosudo,
                "onboarding_scripts": onboarding_scripts,
                "default_windows_cred": def_win.value if def_win else "",
                "default_linux_cred": def_lnx.value if def_lnx else "",
                "instances": instances,
                "spoke_cfg": spoke_cfg,
                "digest_cfg": digest_cfg,
                "alert_rows": alert_rows,
                "alert_kinds": ALERT_CHANNEL_KINDS,
                "alert_event_catalog": ALERT_EVENT_CATALOG,
                "custom_probes": custom_probes,
                "users": users,
                "api_tokens": api_tokens,
                "approvals": approvals,
                "approval_views": approval_views,
                "security_health": security_health,
                "audit_rows": audit_rows,
                "revealed": revealed,
                "default_tz": rt.settings.default_timezone,
                "public_url": pub_url,
            },
            active_nav="settings",
            username=auth,
        )


# ---- Appearance & Custom Branding ----

@router.post("/settings/branding")
@router.post("/settings/appearance")
async def update_appearance(
    request: Request,
    csrf_token: str = Form(...),
    brand_name: str = Form("Lux"),
    tagline: str = Form("Asset Management"),
    instance_name: str = Form("Primary Site"),
    login_headline: str = Form(""),
    footer_text: str = Form(""),
    support_url: str = Form(""),
    hide_powered_by: str = Form(""),
    theme_default: str = Form("system"),
    theme_preset: str = Form("lux-amber"),
    accent_color: str = Form("#f59e0b"),
    agent_service_name: str = Form("lux-agent"),
    agent_display_name: str = Form("Lux Asset Agent"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    if theme_default not in ALLOWED_THEMES:
        theme_default = "system"
    if not HEX_COLOR_RE.match(accent_color.strip()):
        preset = THEME_PRESETS.get(theme_preset)
        accent_color = preset["accent"] if preset else "#f59e0b"

    try:
        clean_support_url = sanitize_http_url(support_url)
    except ValueError as exc:
        return RedirectResponse(url=f"/settings?tab=appearance&err={quote_plus(f'Support URL: {exc}')}", status_code=303)

    safe_svc = re.sub(r"[^a-zA-Z0-9_-]", "", agent_service_name.strip()) or "lux-agent"

    async with rt.session_factory() as session:
        await save_branding_settings(
            session,
            {
                "branding_name": brand_name.strip() or "Lux",
                "branding_tagline": tagline.strip(),
                "branding_instance_name": instance_name.strip() or "Primary Site",
                "branding_login_headline": login_headline.strip(),
                "branding_footer_text": footer_text.strip(),
                "branding_support_url": clean_support_url,
                "branding_hide_powered_by": "true" if hide_powered_by == "1" else "false",
                "branding_theme_default": theme_default,
                "branding_theme_preset": theme_preset,
                "branding_accent_color": accent_color.strip(),
                "branding_agent_service_name": safe_svc,
                "branding_agent_display_name": agent_display_name.strip() or f"{brand_name.strip()} Asset Agent",
            },
        )
        await record_audit(session, actor=auth, action="appearance_updated", target=brand_name.strip())
    return RedirectResponse(url=f"/settings?tab=appearance&ok={quote_plus('Appearance settings updated.')}", status_code=303)


@router.post("/settings/branding/asset")
@router.post("/settings/appearance/asset")
async def upload_appearance_asset(
    request: Request,
    csrf_token: str = Form(...),
    slot: str = Form(...),
    file: UploadFile = File(...),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    content = await file.read()
    try:
        saved = save_branding_asset(rt.settings.branding_dir, slot, file.filename or "asset.png", content)
    except ValueError as exc:
        return RedirectResponse(url=f"/settings?tab=appearance&err={quote_plus(str(exc))}", status_code=303)
    return RedirectResponse(url=f"/settings?tab=appearance&ok={quote_plus(f'Uploaded {saved} for {slot}.')}", status_code=303)


# ---- Multi-Instance Federation ----

@router.post("/settings/instances/add")
async def add_remote_instance(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    mode: str = Form("direct_pull"),
    base_url: str = Form(""),
    remote_token: str = Form(""),
    badge_color: str = Form("#3b82f6"),
    verify_tls: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or "site"
    if not HEX_COLOR_RE.match(badge_color.strip()):
        badge_color = "#3b82f6"

    clean_mode = mode if mode in ("direct_pull", "spoke_relay") else "direct_pull"
    clean_base_url: str | None = None
    if clean_mode == "direct_pull" or base_url.strip():
        try:
            clean_base_url = sanitize_outbound_url(base_url, allow_empty=(clean_mode == "spoke_relay")) or None
        except ValueError as exc:
            return RedirectResponse(url=f"/settings?tab=instances&err={quote_plus(f'Base URL: {exc}')}", status_code=303)

    reveal_key = ""
    async with rt.session_factory() as session:
        inst = RemoteInstance(
            name=name.strip(),
            slug=slug,
            mode=clean_mode,
            base_url=clean_base_url,
            badge_color=badge_color.strip(),
            verify_tls=verify_tls == "1",
            status="unknown",
        )
        session.add(inst)
        try:
            await session.flush()

            if inst.mode == "spoke_relay":
                full_tok, prefix, tok_hash = generate_prefixed_token("lux_fed")
                inst.token_prefix = prefix
                inst.token_hash = tok_hash
                reveal_key = rt.one_time_secrets.put(
                    {
                        "kind": "federation_spoke",
                        "label": inst.name,
                        "token": full_tok,
                        "hub_url": f"{rt.settings.public_url.rstrip('/')}/api/v1/federation/sync",
                    },
                    owner=auth,
                )
            else:
                if not base_url.strip() or not remote_token.strip():
                    await session.rollback()
                    return RedirectResponse(
                        url=f"/settings?tab=instances&err={quote_plus('Direct Pull requires remote Base URL and API/Federation token.')}",
                        status_code=303,
                    )
                inst.encrypted_token = rt.vault.encrypt_json(
                    {"token": remote_token.strip()}, aad=f"remote_instances:{inst.id}"
                )
                # Never store outbound pull tokens in token_hash (prevents inbound cross-direction auth)
                inst.token_hash = None

            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(
                url=f"/settings?tab=instances&err={quote_plus(f'Could not add instance: {exc}')}",
                status_code=303,
            )
        await record_audit(session, actor=auth, action="instance_linked", target=inst.name, summary=f"mode={inst.mode}")

    q = f"&reveal={reveal_key}" if reveal_key else ""
    return RedirectResponse(url=f"/settings?tab=instances{q}&ok={quote_plus(f'Instance {name.strip()} linked.')}", status_code=303)


@router.post("/settings/instances/{instance_id}/sync")
async def sync_remote_instance(request: Request, instance_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        inst = await session.get(RemoteInstance, instance_id)
        if not inst:
            return RedirectResponse(url="/settings?tab=instances", status_code=303)
        try:
            cnt = await pull_remote_instance(session, rt.vault, inst)
            return RedirectResponse(
                url=f"/settings?tab=instances&ok={quote_plus(f'Synced {cnt} host(s) from {inst.name}.')}",
                status_code=303,
            )
        except Exception as exc:
            return RedirectResponse(
                url=f"/settings?tab=instances&err={quote_plus(f'Sync failed: {exc}')}",
                status_code=303,
            )


@router.post("/settings/instances/{instance_id}/delete")
async def delete_remote_instance(request: Request, instance_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        inst = await session.get(RemoteInstance, instance_id)
        if inst:
            await session.delete(inst)
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=instances&ok={quote_plus('Remote instance unlinked.')}", status_code=303)


@router.post("/settings/spoke/save")
async def save_spoke_outbound_config(
    request: Request,
    csrf_token: str = Form(...),
    spoke_enabled: str = Form(""),
    hub_url: str = Form(""),
    spoke_token: str = Form(""),
    verify_tls: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        clean_hub_url = sanitize_outbound_url(hub_url, allow_empty=(spoke_enabled != "1"))
    except ValueError as exc:
        return RedirectResponse(url=f"/settings?tab=instances&err={quote_plus(f'Hub URL: {exc}')}", status_code=303)
    async with rt.session_factory() as session:
        await _upsert_setting(session, "spoke_hub_enabled", "true" if spoke_enabled == "1" else "false")
        await _upsert_setting(session, "spoke_hub_url", clean_hub_url)
        await _upsert_setting(session, "spoke_hub_verify_tls", "true" if verify_tls == "1" else "false")
        if spoke_token.strip():
            enc = rt.vault.encrypt_json({"token": spoke_token.strip()}, aad="app_settings:spoke_hub_token")
            await _upsert_setting(session, "spoke_hub_token_enc", base64.b64encode(enc).decode("ascii"))
        await session.commit()
        await record_audit(session, actor=auth, action="spoke_config_updated", target=clean_hub_url)
    return RedirectResponse(url=f"/settings?tab=instances&ok={quote_plus('Outbound Spoke Relay settings saved.')}", status_code=303)


@router.post("/settings/spoke/push-now")
async def push_spoke_now(request: Request, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    if rt.scheduler is None:
        return RedirectResponse(url=f"/settings?tab=instances&err={quote_plus('Scheduler unavailable.')}", status_code=303)
    ok = await rt.scheduler.push_spoke_to_hub_if_enabled()
    if ok:
        return RedirectResponse(url=f"/settings?tab=instances&ok={quote_plus('Pushed fleet snapshot to Hub successfully.')}", status_code=303)
    return RedirectResponse(
        url=f"/settings?tab=instances&err={quote_plus('Spoke push failed or disabled — check Hub URL, token, and status below.')}",
        status_code=303,
    )


# ---- Encrypted Credentials Vault ----

@router.post("/settings/credentials/generate-ssh")
async def generate_ssh_credential(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    username: str = Form("Administrator"),
    description: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    priv, pub, fp = generate_ed25519_keypair(comment=f"{name.strip()}@lux")
    async with rt.session_factory() as session:
        cred = Credential(
            name=name.strip(),
            kind="ssh_key",
            username=username.strip() or "Administrator",
            encrypted_payload=b"",
            public_key=pub,
            key_fingerprint=fp,
            description=description.strip(),
        )
        session.add(cred)
        try:
            await session.flush()
            cred.encrypted_payload = rt.vault.encrypt_json(
                {"username": cred.username, "private_key": priv}, aad=f"credentials:{cred.id}"
            )
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(
                url=f"/settings?tab=credentials&err={quote_plus(f'Could not generate SSH key: {exc}')}",
                status_code=303,
            )
        await record_audit(session, actor=auth, action="ssh_key_generated", target=cred.name, summary=fp)
    return RedirectResponse(
        url=f"/settings?tab=credentials&ok={quote_plus(f'Generated Ed25519 key {cred.name} ({fp}).')}",
        status_code=303,
    )


@router.post("/settings/credentials/add")
async def add_credential(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    kind: str = Form(...),
    username: str = Form(""),
    private_key: str = Form(""),
    public_key: str = Form(""),
    passphrase: str = Form(""),
    password: str = Form(""),
    api_token: str = Form(""),
    description: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    fp = compute_ssh_public_key_fingerprint(public_key) if public_key.strip() else None
    async with rt.session_factory() as session:
        cred = Credential(
            name=name.strip(),
            kind=kind,
            username=username.strip() or None,
            encrypted_payload=b"",
            public_key=public_key.strip() or None,
            key_fingerprint=fp,
            description=description.strip(),
        )
        session.add(cred)
        resolved_passphrase = passphrase or (password if kind == "ssh_key" else "")
        try:
            await session.flush()
            payload = {
                "username": username.strip(),
                "private_key": private_key.strip(),
                "passphrase": resolved_passphrase,
                "password": password,
                "api_token": api_token.strip(),
            }
            cred.encrypted_payload = rt.vault.encrypt_json(payload, aad=f"credentials:{cred.id}")
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(
                url=f"/settings?tab=credentials&err={quote_plus(f'Could not save credential: {exc}')}",
                status_code=303,
            )
        await record_audit(session, actor=auth, action="credential_added", target=cred.name, summary=kind)
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus(f'Credential {name.strip()} encrypted & saved.')}", status_code=303)


@router.post("/settings/credentials/defaults")
async def save_default_credentials(
    request: Request,
    csrf_token: str = Form(...),
    default_windows_cred: str = Form(""),
    default_linux_cred: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        await _upsert_setting(session, "default_windows_credential_id", default_windows_cred)
        await _upsert_setting(session, "default_linux_credential_id", default_linux_cred)
        await session.commit()
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus('Global credential defaults updated.')}", status_code=303)


@router.post("/settings/credentials/{cred_id}/delete")
async def delete_credential(request: Request, cred_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        c = await session.get(Credential, cred_id)
        if c:
            await session.delete(c)
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus('Credential deleted.')}", status_code=303)


@router.post("/settings/credentials/{cred_id}/edit")
async def edit_credential(
    request: Request,
    cred_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    username: str = Form(""),
    description: str = Form(""),
    password: str = Form(""),
    passphrase: str = Form(""),
    api_token: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        cred = await session.get(Credential, cred_id)
        if not cred:
            return RedirectResponse(url=f"/settings?tab=credentials&err={quote_plus('Credential not found.')}", status_code=303)
        payload = rt.vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        cred.name = name.strip()
        cred.username = username.strip() or None
        cred.description = description.strip()
        payload["username"] = username.strip()
        if password:
            payload["password"] = password
        if passphrase:
            payload["passphrase"] = passphrase
        if api_token.strip():
            payload["api_token"] = api_token.strip()
        cred.encrypted_payload = rt.vault.encrypt_json(payload, aad=f"credentials:{cred.id}")
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/settings?tab=credentials&err={quote_plus(f'Update failed: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="credential_updated", target=cred.name)
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus(f'Credential {name.strip()} updated.')}", status_code=303)


# ---- Extensible Alerts Management ----

def _build_channel_config_and_secrets(
    *,
    kind: str,
    existing_secrets: dict[str, str],
    chat_id: str,
    bot_token: str,
    smtp_host: str,
    smtp_port: str,
    smtp_username: str,
    smtp_password: str,
    from_addr: str,
    to_addr: str,
    use_starttls: bool,
    webhook_url: str,
    webhook_secret: str,
    ntfy_server: str = "",
    ntfy_topic: str = "",
    ntfy_token: str = "",
    pushover_user: str = "",
    pushover_token: str = "",
) -> tuple[dict, dict[str, str]]:
    if kind == "telegram":
        return (
            {"chat_id": chat_id.strip()},
            {"bot_token": bot_token.strip() or existing_secrets.get("bot_token", "")},
        )
    if kind == "email":
        try:
            parsed_port = int(smtp_port.strip() or 587)
        except ValueError:
            raise ValueError("SMTP Port must be a valid integer.") from None
        return (
            {
                "smtp_host": smtp_host.strip(),
                "smtp_port": parsed_port,
                "smtp_username": smtp_username.strip(),
                "from_addr": from_addr.strip(),
                "to_addr": to_addr.strip(),
                "use_starttls": use_starttls,
            },
            {"smtp_password": smtp_password if smtp_password else existing_secrets.get("smtp_password", "")},
        )
    if kind == "discord":
        url = webhook_url.strip() or existing_secrets.get("discord_webhook_url", "")
        if url:
            sanitize_outbound_url(url)
        return ({}, {"discord_webhook_url": url})
    if kind == "slack":
        url = webhook_url.strip() or existing_secrets.get("slack_webhook_url", "")
        if url:
            sanitize_outbound_url(url)
        return ({}, {"slack_webhook_url": url})
    if kind == "teams":
        url = webhook_url.strip() or existing_secrets.get("teams_webhook_url", "")
        if url:
            sanitize_outbound_url(url)
        return ({}, {"teams_webhook_url": url})
    if kind == "ntfy":
        clean_srv = sanitize_outbound_url(ntfy_server.strip() or "https://ntfy.sh")
        return (
            {
                "ntfy_server": clean_srv,
                "ntfy_topic": ntfy_topic.strip(),
            },
            {"ntfy_token": ntfy_token.strip() or existing_secrets.get("ntfy_token", "")},
        )
    if kind == "pushover":
        return (
            {"pushover_user": pushover_user.strip()},
            {"pushover_token": pushover_token.strip() or existing_secrets.get("pushover_token", "")},
        )
    clean_wh = sanitize_outbound_url(webhook_url)
    return (
        {"webhook_url": clean_wh},
        {"webhook_secret": webhook_secret.strip() or existing_secrets.get("webhook_secret", "")},
    )


@router.post("/settings/alerts/save")
async def save_alert_channel(
    request: Request,
    csrf_token: str = Form(...),
    channel_id: str = Form(""),
    name: str = Form(...),
    kind: str = Form(...),
    is_enabled: str = Form(""),
    chat_id: str = Form(""),
    bot_token: str = Form(""),
    smtp_host: str = Form(""),
    smtp_port: str = Form("587"),
    smtp_username: str = Form(""),
    smtp_password: str = Form(""),
    from_addr: str = Form(""),
    to_addr: str = Form(""),
    use_starttls: str = Form(""),
    webhook_url: str = Form(""),
    webhook_secret: str = Form(""),
    ntfy_server: str = Form("https://ntfy.sh"),
    ntfy_topic: str = Form(""),
    ntfy_token: str = Form(""),
    pushover_user: str = Form(""),
    pushover_token: str = Form(""),
    quiet_hours_start: str = Form(""),
    quiet_hours_end: str = Form(""),
    quiet_hours_tz: str = Form("UTC"),
    events: list[str] = Form(default=[]),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    if kind not in ALERT_CHANNEL_KINDS:
        return RedirectResponse(url=f"/settings?tab=alerts&err={quote_plus('Unsupported alert channel type.')}", status_code=303)

    async with rt.session_factory() as session:
        ch = await session.get(AlertChannel, channel_id) if channel_id else None
        existing_secrets = decrypt_channel_secrets(ch, rt.vault) if ch else {}

        try:
            cfg, sec = _build_channel_config_and_secrets(
                kind=kind,
                existing_secrets=existing_secrets,
                chat_id=chat_id,
                bot_token=bot_token,
                smtp_host=smtp_host,
                smtp_port=smtp_port,
                smtp_username=smtp_username,
                smtp_password=smtp_password,
                from_addr=from_addr,
                to_addr=to_addr,
                use_starttls=use_starttls == "1",
                webhook_url=webhook_url,
                webhook_secret=webhook_secret,
                ntfy_server=ntfy_server,
                ntfy_topic=ntfy_topic,
                ntfy_token=ntfy_token,
                pushover_user=pushover_user,
                pushover_token=pushover_token,
            )

            if ch is None:
                ch = AlertChannel(name=name.strip(), kind=kind)
                session.add(ch)
                await session.flush()

            ch.name = name.strip()
            ch.kind = kind
            ch.is_enabled = is_enabled == "1"
            ch.config = cfg
            ch.events = list(events)
            ch.quiet_hours_start = quiet_hours_start.strip()[:8]
            ch.quiet_hours_end = quiet_hours_end.strip()[:8]
            ch.quiet_hours_tz = (quiet_hours_tz.strip() or rt.settings.default_timezone)[:64]
            ch.encrypted_secrets = rt.vault.encrypt_json(sec, aad=f"alert_channels:{ch.id}")
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/settings?tab=alerts&err={quote_plus(f'Could not save alert: {exc}')}", status_code=303)

        await record_audit(session, actor=auth, action="alert_channel_saved", target=ch.name, summary=ch.kind)
    return RedirectResponse(url=f"/settings?tab=alerts&ok={quote_plus(f'Alert {name.strip()} saved.')}", status_code=303)


@router.post("/settings/alerts/test-draft")
async def test_alert_draft(
    request: Request,
    csrf_token: str = Form(...),
    channel_id: str = Form(""),
    name: str = Form("Draft Alert"),
    kind: str = Form(...),
    chat_id: str = Form(""),
    bot_token: str = Form(""),
    smtp_host: str = Form(""),
    smtp_port: str = Form("587"),
    smtp_username: str = Form(""),
    smtp_password: str = Form(""),
    from_addr: str = Form(""),
    to_addr: str = Form(""),
    use_starttls: str = Form(""),
    webhook_url: str = Form(""),
    webhook_secret: str = Form(""),
    ntfy_server: str = Form("https://ntfy.sh"),
    ntfy_topic: str = Form(""),
    ntfy_token: str = Form(""),
    pushover_user: str = Form(""),
    pushover_token: str = Form(""),
):
    """Test an alert directly from the Add/Edit modal without losing form state."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"ok": False, "detail": "Not authenticated."}, status_code=401)
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        existing = await session.get(AlertChannel, channel_id) if channel_id else None
        existing_secrets = decrypt_channel_secrets(existing, rt.vault) if existing else {}
        try:
            cfg, sec = _build_channel_config_and_secrets(
                kind=kind,
                existing_secrets=existing_secrets,
                chat_id=chat_id,
                bot_token=bot_token,
                smtp_host=smtp_host,
                smtp_port=smtp_port,
                smtp_username=smtp_username,
                smtp_password=smtp_password,
                from_addr=from_addr,
                to_addr=to_addr,
                use_starttls=use_starttls == "1",
                webhook_url=webhook_url,
                webhook_secret=webhook_secret,
                ntfy_server=ntfy_server,
                ntfy_topic=ntfy_topic,
                ntfy_token=ntfy_token,
                pushover_user=pushover_user,
                pushover_token=pushover_token,
            )
            branding = await load_branding(session, rt.settings)
            await send_via_config(
                kind=kind,
                config=cfg,
                secrets=sec,
                branding=branding,
                event="test",
                title=f"Test Alert ({name.strip() or kind})",
                body=f"Test notification from {branding.brand_name} ({branding.instance_name}).",
            )
            return JSONResponse({"ok": True, "detail": f"Test alert sent successfully via {ALERT_CHANNEL_KINDS.get(kind, kind)}."})
        except Exception as exc:
            return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)


@router.post("/settings/alerts/digest")
async def save_digest_settings(
    request: Request,
    csrf_token: str = Form(...),
    digest_enabled: str = Form(""),
    digest_cron: str = Form("0 8 * * 1"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    clean_cron = digest_cron.strip() or "0 8 * * 1"
    try:
        compute_next_run(clean_cron, rt.settings.default_timezone)
    except Exception as exc:
        return RedirectResponse(url=f"/settings?tab=alerts&err={quote_plus(f'Invalid digest cron expression: {exc}')}", status_code=303)
    async with rt.session_factory() as session:
        await _upsert_setting(session, "digest_enabled", "true" if digest_enabled == "1" else "false")
        await _upsert_setting(session, "digest_cron", clean_cron)
        await session.commit()
    return RedirectResponse(url=f"/settings?tab=alerts&ok={quote_plus('Fleet Health Digest schedule saved.')}", status_code=303)


@router.post("/settings/alerts/digest/send-now")
async def send_digest_now(request: Request, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        branding = await load_branding(session, rt.settings)
        title, body = await build_fleet_digest_report(session, branding)
        outcomes = await notify_event(session, rt.vault, branding, event="fleet_digest", title=title, body=body, force=True)
        await _upsert_setting(session, "digest_last_sent_at", datetime.now(UTC).isoformat())
        await session.commit()
    summary = ", ".join(f"{k}:{v}" for k, v in outcomes.items()) or "no enabled channels"
    return RedirectResponse(url=f"/settings?tab=alerts&ok={quote_plus(f'Fleet digest dispatched ({summary}).')}", status_code=303)


# ---- Custom Fact Probes (#26) ----

@router.post("/settings/probes/save")
async def save_custom_probe(
    request: Request,
    csrf_token: str = Form(...),
    probe_id: str = Form(""),
    name: str = Form(...),
    slug: str = Form(...),
    os_family: str = Form("any"),
    description: str = Form(""),
    script: str = Form(...),
    is_enabled: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    clean_slug = re.sub(r"[^a-z0-9_-]", "", slug.strip().lower())
    if not clean_slug or clean_slug in ("qbd", "docker", "proxmox", "zfs"):
        return RedirectResponse(
            url=f"/settings?tab=probes&err={quote_plus('Slug must be lowercase alphanumeric and not collide with built-in qbd/docker/proxmox/zfs.')}",
            status_code=303,
        )
    async with rt.session_factory() as session:
        probe = await session.get(CustomProbe, probe_id) if probe_id else None
        if probe is None:
            probe = CustomProbe(name=name.strip(), slug=clean_slug)
            session.add(probe)
        probe.name = name.strip()
        probe.slug = clean_slug
        probe.os_family = os_family if os_family in ("windows", "linux", "any") else "any"
        probe.description = description.strip()
        probe.script = script
        probe.is_enabled = is_enabled == "1"
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/settings?tab=probes&err={quote_plus(f'Could not save probe: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="custom_probe_saved", target=clean_slug)
    return RedirectResponse(url=f"/settings?tab=probes&ok={quote_plus(f'Custom probe {name.strip()} saved.')}", status_code=303)


@router.post("/settings/probes/{probe_id}/toggle")
async def toggle_custom_probe(request: Request, probe_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        p = await session.get(CustomProbe, probe_id)
        if p:
            p.is_enabled = not p.is_enabled
            await session.commit()
    return RedirectResponse(url="/settings?tab=probes", status_code=303)


@router.post("/settings/probes/{probe_id}/delete")
async def delete_custom_probe(request: Request, probe_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        p = await session.get(CustomProbe, probe_id)
        if p:
            await session.delete(p)
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=probes&ok={quote_plus('Custom probe deleted.')}", status_code=303)


@router.post("/settings/alerts/{channel_id}/test")
async def test_saved_alert(request: Request, channel_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        ch = await session.get(AlertChannel, channel_id)
        if not ch:
            return RedirectResponse(url=f"/settings?tab=alerts&err={quote_plus('Alert channel not found.')}", status_code=303)
        branding = await load_branding(session, rt.settings)
        ok, msg = await test_alert_channel(session, rt.vault, branding, ch)
    key = "ok" if ok else "err"
    return RedirectResponse(url=f"/settings?tab=alerts&{key}={quote_plus(msg)}", status_code=303)


@router.post("/settings/alerts/{channel_id}/toggle")
async def toggle_alert_channel(request: Request, channel_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        ch = await session.get(AlertChannel, channel_id)
        if ch:
            ch.is_enabled = not ch.is_enabled
            await session.commit()
    return RedirectResponse(url="/settings?tab=alerts", status_code=303)


@router.post("/settings/alerts/{channel_id}/delete")
async def delete_alert_channel(request: Request, channel_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        ch = await session.get(AlertChannel, channel_id)
        if ch:
            name = ch.name
            await session.delete(ch)
            await session.commit()
            await record_audit(session, actor=auth, action="alert_channel_deleted", target=name)
    return RedirectResponse(url=f"/settings?tab=alerts&ok={quote_plus('Alert channel deleted.')}", status_code=303)


# ---- AI Agent Portal & API Tokens + Approvals ----

@router.post("/settings/tokens/create")
async def create_api_token(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    scopes: list[str] = Form(default=["fleet:read"]),
    approval_scopes: list[str] = Form(default=[]),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    clean_scopes = [s for s in scopes if s in VALID_API_SCOPES] or ["fleet:read"]
    clean_approvals = [s for s in approval_scopes if s in VALID_API_SCOPES]
    full_tok, prefix, tok_hash = generate_prefixed_token("lux")

    async with rt.session_factory() as session:
        session.add(
            ApiToken(
                name=name.strip(),
                description=description.strip(),
                token_prefix=prefix,
                token_hash=tok_hash,
                scopes=clean_scopes,
                approval_scopes=clean_approvals,
                is_active=True,
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/settings?tab=ai&err={quote_plus(f'Could not create token: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="api_token_created", target=name.strip(), summary=",".join(clean_scopes))

    reveal_key = rt.one_time_secrets.put({"kind": "api_token", "label": name.strip(), "token": full_tok}, owner=auth)
    return RedirectResponse(url=f"/settings?tab=ai&reveal={reveal_key}&ok={quote_plus('API / MCP token created.')}", status_code=303)


@router.post("/settings/tokens/{token_id}/revoke")
async def revoke_api_token(request: Request, token_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(ApiToken, token_id)
        if row:
            row.is_active = False
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=ai&ok={quote_plus('Token revoked.')}", status_code=303)


@router.post("/settings/approvals/{approval_id}/decide")
async def decide_approval(
    request: Request,
    approval_id: str,
    csrf_token: str = Form(...),
    decision: str = Form(...),
    note: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    async with rt.session_factory() as session:
        # Atomically claim pending approval to prevent double-click execution races
        claim = await session.execute(
            update(PendingApproval)
            .where(PendingApproval.id == approval_id, PendingApproval.status == "pending")
            .values(
                status="processing" if decision == "approve" else "rejected",
                decision_note=note.strip(),
                decided_at=datetime.now(UTC),
            )
        )
        await session.commit()
        if claim.rowcount != 1:
            return RedirectResponse(url="/settings?tab=ai", status_code=303)

        item = await session.get(PendingApproval, approval_id)
        if not item:
            return RedirectResponse(url="/settings?tab=ai", status_code=303)

        if decision == "approve":
            payload = item.payload or {}
            host_ids = list(payload.get("host_ids") or [])
            tpl_snap = payload.get("template_snapshot") if isinstance(payload.get("template_snapshot"), dict) else None
            tpl_name = payload.get("template_name")
            try:
                if not host_ids:
                    raise ValueError("Approval payload contains no target host IDs.")
                if tpl_snap:
                    # B9: Execute the exact snapshotted template config captured at request time!
                    os_filter = str(tpl_snap.get("os_filter") or "any")
                    resolved_ids = await rt.orchestrator.resolve_targets(
                        session, {"host_ids": host_ids}, os_filter=os_filter
                    )
                    if not resolved_ids:
                        raise ValueError("No active target hosts matched the approved snapshot selector.")
                    run_id = await rt.orchestrator.create_and_start_run(
                        host_ids=resolved_ids,
                        job_type=str(tpl_snap.get("job_type") or "inventory"),
                        job_name=str(tpl_snap.get("name") or tpl_name or "Approved Template"),
                        config=dict(tpl_snap.get("config") or {}),
                        job_template_id=str(tpl_snap.get("id") or "") or None,
                        triggered_by=f"approved:{item.token_name}",
                        rollout_strategy=str(tpl_snap.get("rollout_strategy") or "parallel"),
                        max_concurrency=int(tpl_snap.get("max_concurrency") or 4),
                        snapshot_before_run=bool(tpl_snap.get("snapshot_before_run", False)),
                        snapshot_retention=int(tpl_snap.get("snapshot_retention") or 2),
                    )
                elif tpl_name:
                    tpl = (
                        await session.execute(select(JobTemplate).where(JobTemplate.name == tpl_name))
                    ).scalar_one_or_none()
                    if not tpl:
                        raise ValueError(f"Template '{tpl_name}' no longer exists.")
                    run_id = await rt.orchestrator.start_from_template(
                        tpl.id, target_selector={"host_ids": host_ids}, triggered_by=f"approved:{item.token_name}"
                    )
                else:
                    run_id = await rt.orchestrator.create_and_start_run(
                        host_ids=host_ids,
                        job_type=str(payload.get("job_type") or "inventory"),
                        job_name=f"Approved {payload.get('job_type', 'job')}",
                        config=payload.get("config") or {},
                        triggered_by=f"approved:{item.token_name}",
                    )
                item.status = "executed"
                item.result_summary = f"Run started: {run_id}"
                await session.commit()
                await record_audit(session, actor=auth, action="approval_executed", target=item.id, summary=f"run_id={run_id}")
                return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
            except Exception as exc:
                item.status = "failed"
                item.result_summary = str(exc)
                await session.commit()
                return RedirectResponse(url=f"/settings?tab=ai&err={quote_plus(str(exc))}", status_code=303)
        else:
            await record_audit(session, actor=auth, action="approval_rejected", target=item.id)
    return RedirectResponse(url=f"/settings?tab=ai&ok={quote_plus('Request rejected.')}", status_code=303)


# ---- System & Security ----

@router.post("/settings/password")
async def change_admin_password(
    request: Request,
    csrf_token: str = Form(...),
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    if len(new_password) < 8 or new_password != confirm_password:
        return RedirectResponse(
            url=f"/settings?tab=system&err={quote_plus('Passwords must match and be at least 8 characters.')}",
            status_code=303,
        )
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        user_row = (await session.execute(select(User).where(User.username == auth))).scalar_one_or_none()
        stored_hash = user_row.password_hash if user_row and user_row.password_hash else None
        if not stored_hash and auth == "admin":
            adm_row = await session.get(AppSetting, "admin_password_hash")
            stored_hash = adm_row.value if adm_row else None
        if not verify_password_constant_time(stored_hash, current_password):
            return RedirectResponse(
                url=f"/settings?tab=system&err={quote_plus('Current password is incorrect.')}",
                status_code=303,
            )

        pw_hash = hash_password(new_password)
        new_sv = 1
        role = "admin"
        if user_row:
            user_row.password_hash = pw_hash
            user_row.session_version = (user_row.session_version or 1) + 1
            new_sv = user_row.session_version
            role = user_row.role or "admin"
        if auth == "admin":
            await _upsert_setting(session, "admin_password_hash", pw_hash)
            await _upsert_setting(session, "admin_password_needs_change", "false")
        await session.commit()
        await record_audit(session, actor=auth, action="admin_password_changed", target=auth)
    resp = RedirectResponse(url=f"/settings?tab=system&ok={quote_plus('Password updated (Argon2id).')}", status_code=303)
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


@router.post("/settings/users/create")
async def create_user_account(
    request: Request,
    csrf_token: str = Form(...),
    username: str = Form(...),
    display_name: str = Form(""),
    role: str = Form("operator"),
    password: str = Form(...),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    uname = re.sub(r"[^a-zA-Z0-9_.-]", "", username.strip().lower())
    if not uname or len(password) < 8:
        return RedirectResponse(
            url=f"/settings?tab=users&err={quote_plus('Username required and password must be at least 8 characters.')}",
            status_code=303,
        )
    clean_role = role if role in ("admin", "operator", "viewer") else "operator"
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        session.add(
            User(
                username=uname,
                display_name=display_name.strip() or uname,
                password_hash=hash_password(password),
                role=clean_role,
                is_active=True,
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/settings?tab=users&err={quote_plus(f'Could not create user: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="user_created", target=uname, summary=f"role={clean_role}")
    return RedirectResponse(url=f"/settings?tab=users&ok={quote_plus(f'User {uname} ({clean_role}) created.')}", status_code=303)


@router.post("/settings/users/{user_id}/update")
async def update_user_account(
    request: Request,
    user_id: str,
    csrf_token: str = Form(...),
    role: str = Form("operator"),
    is_active: str = Form(""),
    new_password: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        u = await session.get(User, user_id)
        if not u:
            return RedirectResponse(url=f"/settings?tab=users&err={quote_plus('User not found.')}", status_code=303)
        prev_role = u.role
        prev_active = u.is_active
        pw_changed = False
        if u.username == "admin":
            u.role = "admin"
            u.is_active = True
        else:
            if role in ("admin", "operator", "viewer"):
                u.role = role
            u.is_active = is_active == "1"
        if new_password and len(new_password) >= 8:
            u.password_hash = hash_password(new_password)
            pw_changed = True
            if u.username == "admin":
                await _upsert_setting(session, "admin_password_hash", u.password_hash)
        if u.role != prev_role or u.is_active != prev_active or pw_changed:
            u.session_version = (u.session_version or 1) + 1
        await session.commit()
        await record_audit(session, actor=auth, action="user_updated", target=u.username, summary=f"role={u.role}")
    resp = RedirectResponse(url=f"/settings?tab=users&ok={quote_plus(f'User {u.username} updated.')}", status_code=303)
    if u.username == auth and u.is_active:
        is_https = request.url.scheme == "https" or rt.settings.public_url.lower().startswith("https://")
        resp.set_cookie(
            "lux_session",
            rt.signer.create_session_cookie(u.username, role=u.role, session_version=u.session_version),
            httponly=True,
            secure=is_https,
            samesite="lax",
            max_age=86400 * 7,
        )
    return resp


@router.post("/settings/users/{user_id}/delete")
async def delete_user_account(request: Request, user_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        u = await session.get(User, user_id)
        if u and u.username != "admin":
            uname = u.username
            await session.delete(u)
            await session.commit()
            await record_audit(session, actor=auth, action="user_deleted", target=uname)
            return RedirectResponse(url=f"/settings?tab=users&ok={quote_plus(f'User {uname} deleted.')}", status_code=303)
    return RedirectResponse(url=f"/settings?tab=users&err={quote_plus('Cannot delete default admin account.')}", status_code=303)


@router.get("/settings/backup")
async def download_sqlite_backup(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin",))
    rt = get_runtime(request)
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    fd, tmp_name = tempfile.mkstemp(prefix=f"lux-hot-backup-{ts}-", suffix=".db")
    os.close(fd)
    dest = Path(tmp_name)
    await asyncio.to_thread(hot_backup_sqlite, rt.settings.database_url, dest)
    return FileResponse(
        dest,
        filename=f"lux-hot-backup-{ts}.db",
        media_type="application/octet-stream",
        background=BackgroundTask(dest.unlink, missing_ok=True),
    )
