"""Normalized inventory persistence shared by SSH collectors, compiled lux-agent, and federation."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.db.models import Host, HostFact, InstalledSoftware, InventorySnapshot


def parse_collector_json(raw_output: str) -> dict[str, Any]:
    """Extract the JSON object emitted by a collector (tolerating leading noise/banners)."""
    text = raw_output.strip()
    if not text:
        raise ValueError("Collector returned empty output.")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            return json.loads(text[start : end + 1])
        raise


def _snapshot_content_hash(
    *,
    os_info: dict[str, Any],
    hardware_info: dict[str, Any],
    security_info: dict[str, Any],
    software_digest: list[dict[str, str]],
    pending_updates: list[Any],
    reboot_required: bool,
) -> str:
    """Compute a deterministic content hash ignoring volatile per-second telemetry like ram_free_mb (B10)."""
    stable_hw = {k: v for k, v in (hardware_info or {}).items() if k != "ram_free_mb"}
    canonical = {
        "os_info": os_info or {},
        "hardware_info": stable_hw,
        "security_info": security_info or {},
        "software_digest": software_digest or [],
        "pending_updates": pending_updates or [],
        "reboot_required": bool(reboot_required),
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


async def ingest_host_inventory(
    session: AsyncSession,
    host: Host,
    payload: dict[str, Any],
    *,
    mark_agent_online: bool = False,
) -> InventorySnapshot:
    """Persist normalized inventory, software list, and custom fact probes for a host."""
    now = datetime.now(UTC)

    os_family = str(payload.get("os_family") or host.os_family or "unknown").lower()
    if os_family in ("windows", "linux"):
        host.os_family = os_family

    if payload.get("os_version_summary"):
        host.os_version_summary = str(payload["os_version_summary"])[:256]
    if payload.get("domain_or_workgroup"):
        host.domain_or_workgroup = str(payload["domain_or_workgroup"])[:128]
    if payload.get("uptime_seconds") is not None:
        try:
            host.uptime_seconds = int(payload["uptime_seconds"])
        except (TypeError, ValueError):
            pass

    pending_updates = payload.get("pending_updates") or []
    if not isinstance(pending_updates, list):
        pending_updates = []
    host.pending_updates_count = len(pending_updates)
    host.reboot_required = bool(payload.get("reboot_required", False))

    hw = payload.get("hardware_info")
    if not isinstance(hw, dict):
        hw = {}
    if hw.get("manufacturer"):
        host.manufacturer = str(hw["manufacturer"])[:128]
    if hw.get("model"):
        host.model = str(hw["model"])[:128]
    if hw.get("serial_number"):
        host.serial_number = str(hw["serial_number"])[:128]
    if hw.get("bios_version"):
        host.bios_version = str(hw["bios_version"])[:128]
    if hw.get("mac_address"):
        host.mac_address = str(hw["mac_address"])[:64]
    if isinstance(hw.get("ip_addresses"), list) and hw["ip_addresses"]:
        host.ip_addresses = [str(ip)[:64] for ip in hw["ip_addresses"][:20]]
    if hw.get("last_logged_in_user"):
        host.last_logged_in_user = str(hw["last_logged_in_user"])[:128]

    disks = hw.get("disks") or []
    if isinstance(disks, list) and disks:
        used_vals: list[int] = []
        for d in disks:
            if isinstance(d, dict) and d.get("used_pct") is not None:
                try:
                    used_vals.append(int(d["used_pct"]))
                except (TypeError, ValueError):
                    pass
        host.disk_max_used_pct = max(used_vals) if used_vals else None

    if host.status in ("discovered", "offline"):
        host.status = "active"
    host.offline_strikes = 0
    host.last_seen_at = now
    host.last_inventory_at = now
    if mark_agent_online:
        host.agent_online = True

    sec_info = payload.get("security_info")
    if not isinstance(sec_info, dict):
        sec_info = {}

    software_list = payload.get("installed_software")
    sw_digest: list[dict[str, str]] = []
    if isinstance(software_list, list):
        for item in software_list[:2500]:
            if isinstance(item, dict) and item.get("name"):
                sw_digest.append(
                    {"name": str(item.get("name", ""))[:256], "version": str(item.get("version", ""))[:128]}
                )

    os_info_dict = payload.get("os_info") if isinstance(payload.get("os_info"), dict) else {}
    incoming_hash = _snapshot_content_hash(
        os_info=os_info_dict,
        hardware_info=hw,
        security_info=sec_info,
        software_digest=sw_digest,
        pending_updates=pending_updates,
        reboot_required=host.reboot_required,
    )
    latest_snap = (
        await session.execute(
            select(InventorySnapshot)
            .where(InventorySnapshot.host_id == host.id)
            .order_by(InventorySnapshot.collected_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    unchanged = False
    if latest_snap is not None:
        latest_hash = _snapshot_content_hash(
            os_info=latest_snap.os_info or {},
            hardware_info=latest_snap.hardware_info or {},
            security_info=latest_snap.security_info or {},
            software_digest=latest_snap.software_digest or [],
            pending_updates=latest_snap.pending_updates or [],
            reboot_required=bool(latest_snap.reboot_required),
        )
        if latest_hash == incoming_hash:
            unchanged = True

    if unchanged and latest_snap is not None:
        latest_snap.collected_at = now
        latest_snap.hardware_info = hw
        snapshot = latest_snap
    else:
        snapshot = InventorySnapshot(
            host_id=host.id,
            collected_at=now,
            os_info=os_info_dict,
            hardware_info=hw,
            security_info=sec_info,
            software_digest=sw_digest,
            pending_updates=pending_updates,
            reboot_required=host.reboot_required,
        )
        session.add(snapshot)

    # Refresh installed software table only when supplied AND snapshot content changed (or no rows exist)
    if isinstance(software_list, list) and not unchanged:
        await session.execute(delete(InstalledSoftware).where(InstalledSoftware.host_id == host.id))
        for item in software_list[:2500]:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            session.add(
                InstalledSoftware(
                    host_id=host.id,
                    name=str(item.get("name", ""))[:256],
                    version=str(item.get("version", ""))[:128],
                    publisher=str(item.get("publisher", ""))[:256],
                    install_date=str(item.get("install_date", ""))[:64],
                )
            )

    # Upsert custom fact probes (e.g. QBD, Docker) with deduplication
    facts_list = payload.get("facts")
    existing_facts = {
        f.probe_slug: f
        for f in (await session.execute(select(HostFact).where(HostFact.host_id == host.id))).scalars().all()
    }
    if isinstance(facts_list, list):
        for fact in facts_list:
            if not isinstance(fact, dict) or not fact.get("probe_slug"):
                continue
            slug = str(fact["probe_slug"])[:64]
            f_status = str(fact.get("status", "ok"))[:32]
            f_data = fact.get("data") if isinstance(fact.get("data"), dict) else {}
            # Do not report Docker socket/daemon errors or 0-container noise on hosts not designated as Docker Hosts.
            if slug == "docker" and (host.server_type or "server") != "docker":
                has_err = f_status != "ok" or bool(f_data.get("error"))
                raw_cnt = f_data.get("total_containers")
                containers_len = len(f_data.get("containers") or []) if isinstance(f_data.get("containers"), list) else 0
                total_c = (int(raw_cnt) if isinstance(raw_cnt, (int, float)) else 0) or containers_len
                if has_err or total_c == 0:
                    old_df = existing_facts.pop("docker", None)
                    if old_df is not None:
                        await session.delete(old_df)
                    continue
            row = existing_facts.get(slug)
            if row:
                row.summary_badge = str(fact.get("summary_badge", ""))[:128]
                row.status = f_status
                row.data = f_data
                row.updated_at = now
            else:
                new_fact = HostFact(
                    host_id=host.id,
                    probe_slug=slug,
                    summary_badge=str(fact.get("summary_badge", ""))[:128],
                    status=f_status,
                    data=f_data,
                    updated_at=now,
                )
                session.add(new_fact)
                existing_facts[slug] = new_fact

    # B11: Surface stale APT metadata warning (>48h) so Debian/Proxmox hosts without apt-daily don't read falsely green
    apt_age = payload.get("apt_lists_age_hours")
    if isinstance(apt_age, (int, float)) and apt_age >= 0:
        age_h = int(apt_age)
        stale_fact = existing_facts.get("apt_freshness")
        if age_h >= 48:
            days = age_h // 24
            badge = f"APT cache stale ({days}d)"
            data = {"age_hours": age_h, "hint": "Run 'apt-get update' or enable apt-daily to refresh package metadata."}
            if stale_fact:
                stale_fact.summary_badge = badge
                stale_fact.status = "warning"
                stale_fact.data = data
                stale_fact.updated_at = now
            else:
                session.add(
                    HostFact(
                        host_id=host.id,
                        probe_slug="apt_freshness",
                        summary_badge=badge,
                        status="warning",
                        data=data,
                        updated_at=now,
                    )
                )
        elif stale_fact is not None:
            await session.delete(stale_fact)

    await session.commit()
    return snapshot
