"""Normalized inventory persistence shared by SSH collectors, compiled lux-agent, and federation."""

from __future__ import annotations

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
    host.last_seen_at = now
    host.last_inventory_at = now
    if mark_agent_online:
        host.agent_online = True

    snapshot = InventorySnapshot(
        host_id=host.id,
        collected_at=now,
        os_info=payload.get("os_info") or {},
        hardware_info=hw,
        pending_updates=pending_updates,
        reboot_required=host.reboot_required,
    )
    session.add(snapshot)

    # Refresh installed software table when supplied
    software_list = payload.get("installed_software")
    if isinstance(software_list, list):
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
    if isinstance(facts_list, list):
        existing_facts = {
            f.probe_slug: f
            for f in (await session.execute(select(HostFact).where(HostFact.host_id == host.id))).scalars().all()
        }
        for fact in facts_list:
            if not isinstance(fact, dict) or not fact.get("probe_slug"):
                continue
            slug = str(fact["probe_slug"])[:64]
            row = existing_facts.get(slug)
            if row:
                row.summary_badge = str(fact.get("summary_badge", ""))[:128]
                row.status = str(fact.get("status", "ok"))[:32]
                row.data = fact.get("data") if isinstance(fact.get("data"), dict) else {}
                row.updated_at = now
            else:
                new_fact = HostFact(
                    host_id=host.id,
                    probe_slug=slug,
                    summary_badge=str(fact.get("summary_badge", ""))[:128],
                    status=str(fact.get("status", "ok"))[:32],
                    data=fact.get("data") if isinstance(fact.get("data"), dict) else {},
                    updated_at=now,
                )
                session.add(new_fact)
                existing_facts[slug] = new_fact

    await session.commit()
    return snapshot
