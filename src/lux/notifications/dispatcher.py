"""Notification dispatcher for Telegram Bot API, Email (SMTP), and generic webhooks."""

from __future__ import annotations

import json
import logging
from email.message import EmailMessage
from typing import Any

import aiosmtplib
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.branding.service import BrandingConfig
from lux.db.models import AppSetting
from lux.security.vault import SecretVault

log = logging.getLogger("lux.notifications")


async def _load_alert_config(session: AsyncSession, vault: SecretVault) -> dict[str, Any]:
    rows = (await session.execute(select(AppSetting).where(AppSetting.key.like("alert_%")))).scalars().all()
    kv = {r.key: r.value for r in rows}
    cfg: dict[str, Any] = {
        "telegram_enabled": kv.get("alert_telegram_enabled", "false").lower() == "true",
        "telegram_chat_id": kv.get("alert_telegram_chat_id", "").strip(),
        "telegram_bot_token": "",
        "email_enabled": kv.get("alert_email_enabled", "false").lower() == "true",
        "email_host": kv.get("alert_email_host", "").strip(),
        "email_port": int(kv.get("alert_email_port", "587") or 587),
        "email_username": kv.get("alert_email_username", "").strip(),
        "email_password": "",
        "email_from": kv.get("alert_email_from", "").strip(),
        "email_to": kv.get("alert_email_to", "").strip(),
        "email_tls": kv.get("alert_email_tls", "true").lower() == "true",
        "webhook_enabled": kv.get("alert_webhook_enabled", "false").lower() == "true",
        "webhook_url": kv.get("alert_webhook_url", "").strip(),
        "events": json.loads(kv.get("alert_events_json") or '["job_failed","host_key_changed","approval_pending"]'),
    }

    if kv.get("alert_secrets_enc"):
        try:
            blob = bytes.fromhex(kv["alert_secrets_enc"])
            sec = vault.decrypt_json(blob, aad="app_settings:alert_secrets")
            cfg["telegram_bot_token"] = sec.get("telegram_bot_token", "")
            cfg["email_password"] = sec.get("email_password", "")
        except Exception as exc:
            log.warning("Failed to decrypt alert secrets: %s", exc)
    return cfg


async def send_telegram(bot_token: str, chat_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(url, json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True})
        resp.raise_for_status()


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


async def send_webhook(url: str, payload: dict[str, Any]) -> None:
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(url, json=payload)
        resp.raise_for_status()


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
    """Send a white-labeled notification across all enabled channels subscribed to `event`."""
    cfg = await _load_alert_config(session, vault)
    if not force and event not in cfg["events"]:
        return {"skipped": f"event '{event}' not enabled"}

    prefix = f"[{branding.brand_name}]"
    full_subject = f"{prefix} {title}"
    full_text = f"{full_subject}\n\n{body}"
    outcomes: dict[str, str] = {}

    if cfg["telegram_enabled"] and cfg["telegram_bot_token"] and cfg["telegram_chat_id"]:
        try:
            await send_telegram(cfg["telegram_bot_token"], cfg["telegram_chat_id"], full_text)
            outcomes["telegram"] = "sent"
        except Exception as exc:
            log.warning("Telegram notification failed: %s", exc)
            outcomes["telegram"] = f"error: {exc}"

    if cfg["email_enabled"] and cfg["email_host"] and cfg["email_from"] and cfg["email_to"]:
        try:
            await send_email_smtp(
                host=cfg["email_host"],
                port=cfg["email_port"],
                username=cfg["email_username"],
                password=cfg["email_password"],
                from_addr=cfg["email_from"],
                to_addr=cfg["email_to"],
                subject=full_subject,
                body_text=body,
                brand_name=branding.brand_name,
                use_starttls=cfg["email_tls"],
            )
            outcomes["email"] = "sent"
        except Exception as exc:
            log.warning("Email notification failed: %s", exc)
            outcomes["email"] = f"error: {exc}"

    if cfg["webhook_enabled"] and cfg["webhook_url"]:
        try:
            await send_webhook(
                cfg["webhook_url"],
                {"brand": branding.brand_name, "event": event, "title": title, "body": body},
            )
            outcomes["webhook"] = "sent"
        except Exception as exc:
            log.warning("Webhook notification failed: %s", exc)
            outcomes["webhook"] = f"error: {exc}"

    return outcomes
