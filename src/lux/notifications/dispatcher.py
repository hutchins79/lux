"""Extensible alert dispatcher supporting Telegram, Email, Webhook, Discord, Slack, ntfy, Pushover, and Teams."""

from __future__ import annotations

import logging
import re
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import aiosmtplib
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.branding.service import BrandingConfig
from lux.db.models import AlertChannel, Host
from lux.security.vault import SecretVault

log = logging.getLogger("lux.notifications")

_TELEGRAM_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]+$")
_NTFY_TOPIC_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_BLOCKED_ALERT_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "169.254.170.2"})


def _validate_alert_url(url: str, label: str = "Webhook URL") -> str:
    val = (url or "").strip()
    if not val:
        raise ValueError(f"{label} is required.")
    if any(c in val for c in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} contains illegal control characters.")
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"{label} must be a valid http:// or https:// URL.")
    if parsed.hostname.lower() in _BLOCKED_ALERT_HOSTS:
        raise ValueError(f"{label} target host is not permitted.")
    return val


def _clean_header_value(val: str) -> str:
    return val.replace("\r", "").replace("\n", "").strip()

ALERT_CHANNEL_KINDS: dict[str, str] = {
    "telegram": "Telegram",
    "email": "Email (SMTP)",
    "webhook": "Webhook",
    "discord": "Discord",
    "slack": "Slack",
    "ntfy": "ntfy",
    "pushover": "Pushover",
    "teams": "Microsoft Teams",
}

ALERT_EVENT_CATALOG: list[tuple[str, str]] = [
    ("job_failed", "Job Failed"),
    ("job_completed", "Job Completed"),
    ("host_key_changed", "SSH Key Changed"),
    ("approval_pending", "AI Approval Needed"),
    ("host_offline", "Host Offline"),
    ("disk_warning", "Disk Space Warning"),
    ("warranty_expiring", "Warranty Expiring"),
    ("fleet_digest", "Fleet Health Digest"),
]


def is_in_quiet_hours(channel: AlertChannel, now: datetime | None = None) -> bool:
    """Return True if `now` falls within the channel's configured HH:MM quiet hours window."""
    start_s = (channel.quiet_hours_start or "").strip()
    end_s = (channel.quiet_hours_end or "").strip()
    if not start_s or not end_s:
        return False
    try:
        sh, sm = (int(x) for x in start_s.split(":", 1))
        eh, em = (int(x) for x in end_s.split(":", 1))
        tz = ZoneInfo(channel.quiet_hours_tz or "UTC")
    except Exception:
        return False
    local_now = (now or datetime.now(UTC)).astimezone(tz)
    cur_min = local_now.hour * 60 + local_now.minute
    start_min = sh * 60 + sm
    end_min = eh * 60 + em
    if start_min == end_min:
        return False
    if start_min < end_min:
        return start_min <= cur_min < end_min
    # Wraps across midnight (e.g. 22:00 -> 07:00)
    return cur_min >= start_min or cur_min < end_min


async def send_telegram(bot_token: str, chat_id: str, text: str) -> None:
    tok = (bot_token or "").strip()
    if not tok or not chat_id:
        raise ValueError("Telegram requires both Bot Token and Chat ID.")
    if not _TELEGRAM_TOKEN_RE.match(tok):
        raise ValueError("Telegram Bot Token format is invalid.")
    url = f"https://api.telegram.org/bot{tok}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True})
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        desc = ""
        try:
            desc = str(exc.response.json().get("description") or "")
        except Exception:
            pass
        detail = f" ({desc})" if desc else ""
        raise RuntimeError(f"Telegram API error HTTP {exc.response.status_code}{detail}") from None
    except httpx.RequestError as exc:
        # Never expose the full request URL containing the bot token
        raise RuntimeError(f"Telegram request failed: {type(exc).__name__}") from None


async def send_email_smtp(
    *,
    host: str,
    port: int,
    username: str,
    password: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    body_text: str,
    brand_name: str,
    use_starttls: bool = True,
) -> None:
    if not host or not from_addr or not to_addr:
        raise ValueError("Email requires SMTP Host, From Email, and To Email.")
    msg = EmailMessage()
    msg["From"] = f"{brand_name} <{from_addr}>" if "<" not in from_addr else from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body_text)
    await aiosmtplib.send(
        msg,
        hostname=host,
        port=port,
        username=username or None,
        password=password or None,
        start_tls=use_starttls,
        timeout=20,
    )


async def send_webhook(url: str, payload: dict[str, Any], *, bearer_secret: str = "") -> None:
    clean_url = _validate_alert_url(url, "Webhook URL")
    clean_sec = _clean_header_value(bearer_secret) if bearer_secret else ""
    headers = {"Authorization": f"Bearer {clean_sec}"} if clean_sec else {}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(clean_url, json=payload, headers=headers)
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Webhook HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Webhook request failed: {type(exc).__name__}") from None


async def send_discord(webhook_url: str, title: str, body: str) -> None:
    clean_url = _validate_alert_url(webhook_url, "Discord Webhook URL")
    payload = {
        "embeds": [
            {
                "title": title[:256],
                "description": body[:4000],
                "color": 0xF59E0B,
            }
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(clean_url, json=payload)
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Discord webhook HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Discord request failed: {type(exc).__name__}") from None


async def send_slack(webhook_url: str, title: str, body: str) -> None:
    clean_url = _validate_alert_url(webhook_url, "Slack Webhook URL")
    payload = {"text": f"*{title}*\n{body}"}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(clean_url, json=payload)
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Slack webhook HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Slack request failed: {type(exc).__name__}") from None


async def send_ntfy(server_url: str, topic: str, title: str, body: str, *, token: str = "") -> None:
    clean_topic = (topic or "").strip().lstrip("/")
    if not clean_topic or not _NTFY_TOPIC_RE.match(clean_topic):
        raise ValueError("ntfy requires a valid Topic name (alphanumeric, '.', '_', '-').")
    base = _validate_alert_url(server_url or "https://ntfy.sh", "ntfy Server URL").rstrip("/")
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {_clean_header_value(token)}"
    # Use ntfy JSON publish API so UTF-8 titles (e.g. em-dash) never trigger ASCII header encoding errors.
    payload = {
        "topic": clean_topic,
        "title": title[:200],
        "message": body,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(base, json=payload, headers=headers)
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"ntfy HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"ntfy request failed: {type(exc).__name__}") from None


async def send_pushover(app_token: str, user_key: str, title: str, body: str) -> None:
    if not app_token or not user_key:
        raise ValueError("Pushover requires both App API Token and User Key.")
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.pushover.net/1/messages.json",
                data={"token": app_token, "user": user_key, "title": title[:250], "message": body[:1024]},
            )
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Pushover API HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Pushover request failed: {type(exc).__name__}") from None


async def send_teams(webhook_url: str, title: str, body: str) -> None:
    clean_url = _validate_alert_url(webhook_url, "Microsoft Teams Webhook URL")
    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": "F59E0B",
        "summary": title[:200],
        "title": title[:256],
        "text": body.replace("\n", "  \n"),
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(clean_url, json=payload)
            resp.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Teams webhook HTTP {exc.response.status_code}") from None
    except httpx.RequestError as exc:
        raise RuntimeError(f"Teams request failed: {type(exc).__name__}") from None


def summarize_channel_target(channel: AlertChannel) -> str:
    cfg = channel.config or {}
    if channel.kind == "telegram":
        return f"Chat {cfg.get('chat_id', '—')}"
    if channel.kind == "email":
        return f"{cfg.get('to_addr', '—')} via {cfg.get('smtp_host', '—')}:{cfg.get('smtp_port', 587)}"
    if channel.kind == "webhook":
        return str(cfg.get("webhook_url", "—"))
    if channel.kind in ("discord", "slack", "teams"):
        return "Webhook configured" if (channel.encrypted_secrets or cfg.get("webhook_url")) else "—"
    if channel.kind == "ntfy":
        return f"{(cfg.get('ntfy_server') or 'https://ntfy.sh').rstrip('/')}/{cfg.get('ntfy_topic', '—')}"
    if channel.kind == "pushover":
        uk = str(cfg.get("pushover_user") or "")
        return f"User {uk[:6]}..." if uk else "—"
    return "—"


def decrypt_channel_secrets(channel: AlertChannel, vault: SecretVault) -> dict[str, str]:
    if not channel.encrypted_secrets:
        return {}
    return vault.decrypt_json(channel.encrypted_secrets, aad=f"alert_channels:{channel.id}")


async def send_via_config(
    *,
    kind: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    branding: BrandingConfig,
    event: str,
    title: str,
    body: str,
) -> None:
    prefix = f"[{branding.brand_name}]"
    full_subject = f"{prefix} {title}"
    full_text = f"{full_subject}\n\n{body}"

    if kind == "telegram":
        await send_telegram(
            str(secrets.get("bot_token") or ""),
            str(config.get("chat_id") or ""),
            full_text,
        )
    elif kind == "email":
        await send_email_smtp(
            host=str(config.get("smtp_host") or ""),
            port=int(config.get("smtp_port") or 587),
            username=str(config.get("smtp_username") or ""),
            password=str(secrets.get("smtp_password") or ""),
            from_addr=str(config.get("from_addr") or ""),
            to_addr=str(config.get("to_addr") or ""),
            subject=full_subject,
            body_text=body,
            brand_name=branding.brand_name,
            use_starttls=bool(config.get("use_starttls", True)),
        )
    elif kind == "webhook":
        await send_webhook(
            str(config.get("webhook_url") or ""),
            {"brand": branding.brand_name, "event": event, "title": title, "body": body},
            bearer_secret=str(secrets.get("webhook_secret") or ""),
        )
    elif kind == "discord":
        url = str(secrets.get("discord_webhook_url") or config.get("webhook_url") or "")
        await send_discord(url, full_subject, body)
    elif kind == "slack":
        url = str(secrets.get("slack_webhook_url") or config.get("webhook_url") or "")
        await send_slack(url, full_subject, body)
    elif kind == "ntfy":
        await send_ntfy(
            str(config.get("ntfy_server") or "https://ntfy.sh"),
            str(config.get("ntfy_topic") or ""),
            full_subject,
            body,
            token=str(secrets.get("ntfy_token") or ""),
        )
    elif kind == "pushover":
        await send_pushover(
            str(secrets.get("pushover_token") or ""),
            str(config.get("pushover_user") or ""),
            full_subject,
            body,
        )
    elif kind == "teams":
        url = str(secrets.get("teams_webhook_url") or config.get("webhook_url") or "")
        await send_teams(url, full_subject, body)
    else:
        raise ValueError(f"Unsupported alert channel type: {kind}")


async def test_alert_channel(
    session: AsyncSession,
    vault: SecretVault,
    branding: BrandingConfig,
    channel: AlertChannel,
) -> tuple[bool, str]:
    """Send a test notification to a single configured AlertChannel and persist test status."""
    secrets = decrypt_channel_secrets(channel, vault)
    now = datetime.now(UTC)
    try:
        await send_via_config(
            kind=channel.kind,
            config=channel.config or {},
            secrets=secrets,
            branding=branding,
            event="test",
            title=f"Test Alert ({channel.name})",
            body=f"Alert channel '{channel.name}' on {branding.brand_name} ({branding.instance_name}) is working.",
        )
        channel.last_tested_at = now
        channel.last_test_status = "ok"
        await session.commit()
        return True, f"Test notification sent via '{channel.name}'."
    except Exception as exc:
        channel.last_tested_at = now
        channel.last_test_status = f"error: {str(exc)[:180]}"
        await session.commit()
        return False, f"Test failed for '{channel.name}': {exc}"


async def notify_event(
    session: AsyncSession,
    vault: SecretVault,
    branding: BrandingConfig,
    *,
    event: str,
    title: str,
    body: str,
    force: bool = False,
) -> dict[str, str]:
    """Dispatch a notification across all enabled AlertChannel rows subscribed to `event`."""
    channels = (
        await session.execute(select(AlertChannel).where(AlertChannel.is_enabled.is_(True)))
    ).scalars().all()

    outcomes: dict[str, str] = {}
    for ch in channels:
        if not force and event not in (ch.events or []):
            continue
        if not force and is_in_quiet_hours(ch):
            outcomes[ch.name] = "quiet_hours"
            continue
        try:
            secrets = decrypt_channel_secrets(ch, vault)
            await send_via_config(
                kind=ch.kind,
                config=ch.config or {},
                secrets=secrets,
                branding=branding,
                event=event,
                title=title,
                body=body,
            )
            outcomes[ch.name] = "sent"
        except Exception as exc:
            log.warning("Alert channel '%s' (%s) failed: %s", ch.name, ch.kind, exc)
            outcomes[ch.name] = f"error: {exc}"
    return outcomes


async def build_fleet_digest_report(session: AsyncSession, branding: BrandingConfig) -> tuple[str, str]:
    """Generate a concise fleet compliance, disk, offline, and warranty health digest."""
    hosts = (
        await session.execute(select(Host).where(Host.status.in_(("active", "offline"))).order_by(Host.hostname))
    ).scalars().all()
    total = len(hosts)
    compliant = sum(1 for h in hosts if h.pending_updates_count == 0 and not h.reboot_required and h.status != "offline")
    pct = int(round((compliant / total) * 100)) if total else 100
    pending_hosts = [h for h in hosts if h.pending_updates_count > 0]
    reboot_hosts = [h for h in hosts if h.reboot_required]
    offline_hosts = [h for h in hosts if h.status == "offline" and not h.maintenance_mode]
    disk_warn = [h for h in hosts if h.disk_max_used_pct is not None and h.disk_max_used_pct >= 85]

    today = date.today()
    soon_cutoff = today + timedelta(days=45)
    expiring_warranties: list[str] = []
    for h in hosts:
        if h.warranty_expires:
            try:
                wdate = date.fromisoformat(h.warranty_expires)
                if wdate <= soon_cutoff:
                    expiring_warranties.append(f"{h.hostname} ({h.warranty_expires})")
            except ValueError:
                pass

    title = f"Fleet Health Digest ({branding.instance_name}) — {pct}% Compliant"
    lines = [
        f"Managed Assets: {total} ({compliant}/{total} compliant — {pct}%)",
        f"Pending Updates: {sum(h.pending_updates_count for h in pending_hosts)} across {len(pending_hosts)} host(s)",
        f"Reboot Required: {len(reboot_hosts)}" + (f" ({', '.join(h.hostname for h in reboot_hosts[:8])})" if reboot_hosts else ""),
        f"Offline Hosts: {len(offline_hosts)}" + (f" ({', '.join(h.hostname for h in offline_hosts[:8])})" if offline_hosts else ""),
        f"Disk Warnings (>=85%): {len(disk_warn)}" + (f" ({', '.join(f'{h.hostname} {h.disk_max_used_pct}%' for h in disk_warn[:8])})" if disk_warn else ""),
    ]
    if expiring_warranties:
        lines.append(f"Warranties Expiring <=45d: {', '.join(expiring_warranties[:8])}")
    return title, "\n".join(lines)
