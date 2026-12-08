"""Web UI routes for Settings Hub: Appearance, Instances, Credentials, Alerts, AI Portal, System."""

from __future__ import annotations

import asyncio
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
    AlertChannel,
    ApiToken,
    AppSetting,
    AuditEvent,
    Credential,
    JobTemplate,
    PendingApproval,
    RemoteInstance,
)
from lux.db.session import hot_backup_sqlite
from lux.notifications.dispatcher import (
    ALERT_CHANNEL_KINDS,
    ALERT_EVENT_CATALOG,
    decrypt_channel_secrets,
    send_via_config,
    summarize_channel_target,
    test_alert_channel,
)
from lux.security.auth import (
    VALID_API_SCOPES,
    generate_prefixed_token,
    hash_password,
)
from lux.security.vault import compute_ssh_public_key_fingerprint, generate_ed25519_keypair
from lux.transport.federation import pull_remote_instance
from lux.transport.ssh_client import build_linux_openssh_bootstrap, build_windows_openssh_bootstrap
from lux.web.deps import (
    get_runtime,
    record_audit,
    render_page,
    require_admin_or_redirect,
    require_csrf,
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
    rt = get_runtime(request)

    # Support backwards-compatible tab=branding link -> appearance
    if tab == "branding":
        tab = "appearance"

    async with rt.session_factory() as session:
        credentials = (await session.execute(select(Credential).order_by(Credential.name))).scalars().all()
        instances = (await session.execute(select(RemoteInstance).order_by(RemoteInstance.name))).scalars().all()
        alert_channels = (await session.execute(select(AlertChannel).order_by(AlertChannel.name))).scalars().all()
        api_tokens = (await session.execute(select(ApiToken).order_by(ApiToken.created_at.desc()))).scalars().all()
        approvals = (
            await session.execute(select(PendingApproval).order_by(PendingApproval.created_at.desc()).limit(30))
        ).scalars().all()
        audit_rows = (
            await session.execute(select(AuditEvent).order_by(AuditEvent.timestamp.desc()).limit(60))
        ).scalars().all()
        def_win = await session.get(AppSetting, "default_windows_credential_id")
        def_lnx = await session.get(AppSetting, "default_linux_credential_id")

        onboarding_scripts: dict[str, dict[str, str]] = {}
        for c in credentials:
            if c.kind == "ssh_key" and c.public_key:
                onboarding_scripts[c.id] = {
                    "windows": build_windows_openssh_bootstrap(c.public_key),
                    "linux": build_linux_openssh_bootstrap(c.public_key, username=c.username or "root"),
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
                "has_secrets": bool(ch.encrypted_secrets),
                "last_test_status": ch.last_test_status,
                "last_tested_at": ch.last_tested_at,
            }
            for ch in alert_channels
        ]

        revealed = rt.one_time_secrets.pop(reveal) if reveal else None

        return await render_page(
            request,
            session,
            "settings.html",
            {
                "active_tab": tab,
                "credentials": credentials,
                "onboarding_scripts": onboarding_scripts,
                "default_windows_cred": def_win.value if def_win else "",
                "default_linux_cred": def_lnx.value if def_lnx else "",
                "instances": instances,
                "alert_rows": alert_rows,
                "alert_kinds": ALERT_CHANNEL_KINDS,
                "alert_event_catalog": ALERT_EVENT_CATALOG,
                "api_tokens": api_tokens,
                "approvals": approvals,
                "audit_rows": audit_rows,
                "revealed": revealed,
                "public_url": rt.settings.public_url.rstrip("/"),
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
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or "site"
    if not HEX_COLOR_RE.match(badge_color.strip()):
        badge_color = "#3b82f6"

    reveal_key = ""
    async with rt.session_factory() as session:
        inst = RemoteInstance(
            name=name.strip(),
            slug=slug,
            mode=mode if mode in ("direct_pull", "spoke_relay") else "direct_pull",
            base_url=base_url.strip().rstrip("/") or None,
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
                    }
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
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        inst = await session.get(RemoteInstance, instance_id)
        if inst:
            await session.delete(inst)
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=instances&ok={quote_plus('Remote instance unlinked.')}", status_code=303)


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
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        c = await session.get(Credential, cred_id)
        if c:
            await session.delete(c)
            await session.commit()
    return RedirectResponse(url=f"/settings?tab=credentials&ok={quote_plus('Credential deleted.')}", status_code=303)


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
    return (
        {"webhook_url": webhook_url.strip()},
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
    events: list[str] = Form(default=[]),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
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
):
    """Test an alert directly from the Add/Edit modal without losing form state."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"ok": False, "detail": "Not authenticated."}, status_code=401)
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


@router.post("/settings/alerts/{channel_id}/test")
async def test_saved_alert(request: Request, channel_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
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

    reveal_key = rt.one_time_secrets.put({"kind": "api_token", "label": name.strip(), "token": full_tok})
    return RedirectResponse(url=f"/settings?tab=ai&reveal={reveal_key}&ok={quote_plus('API / MCP token created.')}", status_code=303)


@router.post("/settings/tokens/{token_id}/revoke")
async def revoke_api_token(request: Request, token_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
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
            tpl_name = payload.get("template_name")
            try:
                if not host_ids:
                    raise ValueError("Approval payload contains no target host IDs.")
                if tpl_name:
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
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_csrf(request, csrf_token, auth)
    if len(new_password) < 8 or new_password != confirm_password:
        return RedirectResponse(
            url=f"/settings?tab=system&err={quote_plus('Passwords must match and be at least 8 characters.')}",
            status_code=303,
        )
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        await _upsert_setting(session, "admin_password_hash", hash_password(new_password))
        await session.commit()
        await record_audit(session, actor=auth, action="admin_password_changed")
    return RedirectResponse(url=f"/settings?tab=system&ok={quote_plus('Admin password updated (Argon2id).')}", status_code=303)


@router.get("/settings/backup")
async def download_sqlite_backup(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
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
