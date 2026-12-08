"""Extensible alert dispatcher supporting Telegram, Email (SMTP), Webhook, and future providers."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

import aiosmtplib
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.branding.service import BrandingConfig
from lux.db.models import AlertChannel
from lux.security.vault import SecretVault

log = logging.getLogger("lux.notifications")

ALERT_CHANNEL_KINDS: dict[str, str] = {
    "telegram": "Telegram",
    "email": "Email (SMTP)",
    "webhook": "Webhook",
}

ALERT_EVENT_CATALOG: list[tuple[str, str]] = [
    ("job_failed", "Job Failed"),
    ("job_completed", "Job Completed"),
    ("host_key_changed", "SSH Key Changed"),
    ("approval_pending", "AI Approval Needed"),
    ("host_offline", "Host Offline"),
]


async def send_telegram(bot_token: str, chat_id: str, text: str) -> None:
    if not bot_token or not chat_id:
        raise ValueError("Telegram requires both Bot Token and Chat ID.")
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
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
    if not url:
        raise ValueError("Webhook requires a target URL.")
    headers = {"Authorization": f"Bearer {bearer_secret}"} if bearer_secret else {}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(url, json=payload, headers=headers)
        resp.raise_for_status()


def summarize_channel_target(channel: AlertChannel) -> str:
    cfg = channel.config or {}
    if channel.kind == "telegram":
        return f"Chat {cfg.get('chat_id', '—')}"
    if channel.kind == "email":
        return f"{cfg.get('to_addr', '—')} via {cfg.get('smtp_host', '—')}:{cfg.get('smtp_port', 587)}"
    if channel.kind == "webhook":
        return str(cfg.get("webhook_url", "—"))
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
