"""Multi-instance Federation: link remote Lux installs (e.g. Work LAN) into one primary dashboard."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from lux import __version__
from lux.db.models import Host, HostFact, InstalledSoftware, RemoteInstance
from lux.security.vault import SecretVault

log = logging.getLogger("lux.federation")


async def build_local_federation_snapshot(session: AsyncSession, instance_name: str) -> dict[str, Any]:
    """Export all local (non-federated) hosts, facts, and compact software for hub ingestion."""
    hosts = (
        await session.execute(
            select(Host).where(Host.remote_instance_id.is_(None), Host.status != "ignored")
        )
    ).scalars().all()

    host_ids = [h.id for h in hosts]
    facts_by_host: dict[str, list[HostFact]] = {}
    sw_by_host: dict[str, list[InstalledSoftware]] = {}
    if host_ids:
        for f in (await session.execute(select(HostFact).where(HostFact.host_id.in_(host_ids)))).scalars().all():
            facts_by_host.setdefault(f.host_id, []).append(f)
        for s in (
            await session.execute(select(InstalledSoftware).where(InstalledSoftware.host_id.in_(host_ids)))
        ).scalars().all():
            bucket = sw_by_host.setdefault(s.host_id, [])
            if len(bucket) < 500:
                bucket.append(s)

    exported_hosts: list[dict[str, Any]] = []
    for h in hosts:
        facts = facts_by_host.get(h.id, [])
        sw = sw_by_host.get(h.id, [])
        exported_hosts.append(
            {
                "remote_host_id": h.id,
                "hostname": h.hostname,
                "address": h.address,
                "ssh_port": h.ssh_port,
                "transport_mode": h.transport_mode,
                "agent_online": h.agent_online,
                "agent_version": h.agent_version,
                "os_family": h.os_family,
                "os_version_summary": h.os_version_summary,
                "domain_or_workgroup": h.domain_or_workgroup,
                "tags": h.tags or [],
                "status": h.status,
                "reboot_required": h.reboot_required,
                "pending_updates_count": h.pending_updates_count,
                "disk_max_used_pct": h.disk_max_used_pct,
                "uptime_seconds": h.uptime_seconds,
                "manufacturer": h.manufacturer,
                "model": h.model,
                "serial_number": h.serial_number,
                "bios_version": h.bios_version,
                "mac_address": h.mac_address,
                "asset_tag": h.asset_tag,
                "owner": h.owner,
                "location": h.location,
                "warranty_expires": h.warranty_expires,
                "maintenance_mode": h.maintenance_mode,
                "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
                "last_inventory_at": h.last_inventory_at.isoformat() if h.last_inventory_at else None,
                "facts": [
                    {
                        "probe_slug": f.probe_slug,
                        "summary_badge": f.summary_badge,
                        "status": f.status,
                        "data": f.data or {},
                    }
                    for f in facts
                ],
                "installed_software": [
                    {"name": s.name, "version": s.version, "publisher": s.publisher}
                    for s in sw
                ],
            }
        )

    return {
        "instance_name": instance_name,
        "version": __version__,
        "synced_at": datetime.now(UTC).isoformat(),
        "hosts": exported_hosts,
    }


async def ingest_remote_snapshot(
    session: AsyncSession,
    instance: RemoteInstance,
    snapshot: dict[str, Any],
    *,
    allow_mass_delete: bool = False,
) -> int:
    """Mirror/update hosts received from a federated remote Lux instance (Direct Pull or Spoke Relay)."""
    if not isinstance(snapshot, dict):
        raise ValueError("Federation snapshot payload must be a JSON object.")
    raw_incoming = snapshot.get("hosts")
    if raw_incoming is None:
        raw_incoming = []
    if not isinstance(raw_incoming, list):
        raise ValueError("Federation snapshot 'hosts' must be a list.")

    now = datetime.now(UTC)
    existing_hosts = {
        h.remote_host_id: h
        for h in (
            await session.execute(select(Host).where(Host.remote_instance_id == instance.id))
        ).scalars().all()
        if h.remote_host_id
    }

    # B13: Ignore malformed non-dict items and deduplicate repeated remote_host_ids cleanly.
    deduped_incoming: dict[str, dict[str, Any]] = {}
    for raw_item in raw_incoming:
        if not isinstance(raw_item, dict):
            continue
        rid = str(raw_item.get("remote_host_id") or "").strip()[:128]
        if not rid:
            continue
        deduped_incoming[rid] = raw_item

    incoming_ids = set(deduped_incoming.keys())
    to_remove = [rid for rid in existing_hosts if rid not in incoming_ids]

    # B13 Mass-wipe safety guard: refuse to delete >75% of >=5 existing mirrored hosts in a single sync.
    mass_delete_blocked = (
        not allow_mass_delete
        and len(existing_hosts) >= 5
        and len(to_remove) / len(existing_hosts) > 0.75
    )
    if mass_delete_blocked:
        msg = (
            f"Mass-wipe guard triggered: snapshot from '{instance.name}' would remove "
            f"{len(to_remove)}/{len(existing_hosts)} mirrored hosts; skipping deletions."
        )
        log.warning(msg)
        instance.last_error = msg
    else:
        # Remove hosts deleted on the remote site BEFORE inserting new ones so recreated hostnames never collide.
        removed_any = False
        for rid in to_remove:
            old_host = existing_hosts.pop(rid, None)
            if old_host is not None:
                await session.delete(old_host)
                removed_any = True
        if removed_any:
            await session.flush()

    seen_remote_ids: set[str] = set()
    for rid, item in deduped_incoming.items():
        seen_remote_ids.add(rid)
        host = existing_hosts.get(rid)
        if host is None:
            host = Host(
                remote_instance_id=instance.id,
                remote_host_id=rid,
                hostname=str(item.get("hostname") or rid)[:255],
                address=str(item.get("address") or "")[:255],
            )
            session.add(host)
            await session.flush()
            existing_hosts[rid] = host

        host.hostname = str(item.get("hostname") or host.hostname)[:255]
        host.address = str(item.get("address") or host.address)[:255]
        try:
            host.ssh_port = int(item.get("ssh_port") or 22)
        except (TypeError, ValueError):
            host.ssh_port = 22
        host.transport_mode = str(item.get("transport_mode") or "ssh")[:16]
        host.agent_online = bool(item.get("agent_online", False))
        host.agent_version = str(item["agent_version"])[:32] if item.get("agent_version") else None
        host.os_family = str(item.get("os_family") or "unknown")[:32]
        host.os_version_summary = str(item.get("os_version_summary") or "")[:256]
        host.domain_or_workgroup = str(item.get("domain_or_workgroup") or "")[:128]
        host.tags = list(item.get("tags") or []) if isinstance(item.get("tags"), list) else []
        host.status = str(item.get("status") or "active")[:32]
        host.reboot_required = bool(item.get("reboot_required", False))
        try:
            host.pending_updates_count = int(item.get("pending_updates_count") or 0)
        except (TypeError, ValueError):
            host.pending_updates_count = 0
        host.disk_max_used_pct = item.get("disk_max_used_pct") if isinstance(item.get("disk_max_used_pct"), int) else None
        host.uptime_seconds = item.get("uptime_seconds") if isinstance(item.get("uptime_seconds"), int) else None
        host.manufacturer = str(item.get("manufacturer") or "")[:128]
        host.model = str(item.get("model") or "")[:128]
        host.serial_number = str(item.get("serial_number") or "")[:128]
        host.bios_version = str(item.get("bios_version") or "")[:128]
        host.mac_address = str(item.get("mac_address") or "")[:64]
        host.asset_tag = str(item.get("asset_tag") or "")[:128]
        host.owner = str(item.get("owner") or "")[:128]
        host.location = str(item.get("location") or "")[:128]
        host.warranty_expires = str(item.get("warranty_expires") or "")[:32]
        host.maintenance_mode = bool(item.get("maintenance_mode", False))
        host.last_seen_at = _parse_iso(item.get("last_seen_at")) or now
        host.last_inventory_at = _parse_iso(item.get("last_inventory_at"))

        # Sync custom facts (deduplicated by probe_slug)
        await session.execute(delete(HostFact).where(HostFact.host_id == host.id))
        seen_slugs: set[str] = set()
        for f in item.get("facts") or []:
            if isinstance(f, dict) and f.get("probe_slug"):
                slug = str(f["probe_slug"])[:64]
                if slug in seen_slugs:
                    continue
                seen_slugs.add(slug)
                session.add(
                    HostFact(
                        host_id=host.id,
                        probe_slug=slug,
                        summary_badge=str(f.get("summary_badge", ""))[:128],
                        status=str(f.get("status", "ok"))[:32],
                        data=f.get("data") if isinstance(f.get("data"), dict) else {},
                    )
                )

        # Sync software list for cross-instance software search
        if isinstance(item.get("installed_software"), list):
            await session.execute(delete(InstalledSoftware).where(InstalledSoftware.host_id == host.id))
            for s in item["installed_software"][:500]:
                if isinstance(s, dict) and s.get("name"):
                    session.add(
                        InstalledSoftware(
                            host_id=host.id,
                            name=str(s["name"])[:256],
                            version=str(s.get("version", ""))[:128],
                            publisher=str(s.get("publisher", ""))[:256],
                        )
                    )

    instance.status = "online"
    instance.remote_version = str(snapshot.get("version") or "")
    instance.last_sync_at = now
    if not mass_delete_blocked:
        instance.last_error = None
    await session.commit()
    return len(seen_remote_ids)


async def pull_remote_instance(
    session: AsyncSession,
    vault: SecretVault,
    instance: RemoteInstance,
) -> int:
    """Direct Pull sync from a remote Lux instance over HTTPS."""
    if not instance.base_url or not instance.encrypted_token:
        raise ValueError("Direct pull requires both base_url and a federation token.")
    secret = vault.decrypt_json(instance.encrypted_token, aad=f"remote_instances:{instance.id}")
    token = secret["token"]
    url = f"{instance.base_url.rstrip('/')}/api/v1/federation/snapshot"
    inst_id = instance.id
    try:
        async with httpx.AsyncClient(verify=instance.verify_tls, timeout=25.0) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            resp.raise_for_status()
            snapshot = resp.json()
        return await ingest_remote_snapshot(session, instance, snapshot)
    except Exception as exc:
        await session.rollback()
        fresh = await session.get(RemoteInstance, inst_id)
        if fresh:
            fresh.status = "offline"
            fresh.last_error = str(exc)[:500]
            await session.commit()
        raise


async def trigger_remote_job(
    vault: SecretVault,
    instance: RemoteInstance,
    *,
    remote_host_id: str,
    job_type: str,
    config: dict[str, Any],
) -> dict[str, Any]:
    """Proxy a job execution request to a Direct Pull federated remote Lux instance."""
    if instance.mode != "direct_pull" or not instance.base_url or not instance.encrypted_token:
        raise RuntimeError(
            f"Remote instance '{instance.name}' is in '{instance.mode}' mode; direct job proxy requires Direct Pull."
        )
    secret = vault.decrypt_json(instance.encrypted_token, aad=f"remote_instances:{instance.id}")
    token = secret["token"]
    url = f"{instance.base_url.rstrip('/')}/api/v1/federation/execute"
    async with httpx.AsyncClient(verify=instance.verify_tls, timeout=300.0) as client:
        resp = await client.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={"host_id": remote_host_id, "job_type": job_type, "config": config},
        )
        resp.raise_for_status()
        return resp.json()


async def fetch_remote_run(
    vault: SecretVault,
    instance: RemoteInstance,
    remote_run_id: str,
) -> dict[str, Any]:
    """Fetch remote run status and host logs from a Direct Pull federated Lux instance."""
    if instance.mode != "direct_pull" or not instance.base_url or not instance.encrypted_token:
        raise RuntimeError("Direct Pull instance credentials required.")
    secret = vault.decrypt_json(instance.encrypted_token, aad=f"remote_instances:{instance.id}")
    token = secret["token"]
    url = f"{instance.base_url.rstrip('/')}/api/v1/federation/runs/{remote_run_id}"
    async with httpx.AsyncClient(verify=instance.verify_tls, timeout=20.0) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
        resp.raise_for_status()
        return resp.json()


async def push_snapshot_to_hub(
    session: AsyncSession,
    *,
    hub_url: str,
    spoke_token: str,
    instance_name: str,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """Spoke-side outbound relay: push this instance's local fleet snapshot to a Hub Lux server."""
    if not hub_url.strip() or not spoke_token.strip():
        raise ValueError("Hub URL and spoke federation token are required.")
    target = hub_url.strip().rstrip("/")
    if not target.endswith("/api/v1/federation/sync"):
        target = f"{target}/api/v1/federation/sync"
    snapshot = await build_local_federation_snapshot(session, instance_name)
    async with httpx.AsyncClient(verify=verify_tls, timeout=30.0) as client:
        resp = await client.post(
            target,
            headers={"Authorization": f"Bearer {spoke_token.strip()}"},
            json=snapshot,
        )
        resp.raise_for_status()
        return resp.json()


def _parse_iso(val: Any) -> datetime | None:
    if not val:
        return None
    try:
        return datetime.fromisoformat(str(val))
    except Exception:
        return None
