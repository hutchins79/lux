"""Lightweight SQLite-backed async cron scheduler, heartbeat monitor, auto-discovery, federation relay & digest."""

from __future__ import annotations

import asyncio
import base64
import logging
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from croniter import croniter
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from lux.branding.service import load_branding
from lux.config import Settings
from lux.db.models import (
    AppSetting,
    AuditEvent,
    FleetMetricSample,
    Host,
    InventorySnapshot,
    JobRun,
    Network,
    RemoteInstance,
    Schedule,
)
from lux.notifications.dispatcher import build_fleet_digest_report, notify_event
from lux.security.vault import SecretVault
from lux.transport.discovery import discover_network
from lux.transport.federation import pull_remote_instance, push_snapshot_to_hub

log = logging.getLogger("lux.scheduler")


def compute_next_run(cron_expr: str, tz_name: str = "UTC", base: datetime | None = None) -> datetime:
    tz = ZoneInfo(tz_name or "UTC")
    ref = (base or datetime.now(UTC)).astimezone(tz)
    nxt = croniter(cron_expr, ref).get_next(datetime)
    return nxt.astimezone(UTC)


async def _tcp_probe(address: str, port: int, timeout: float = 2.5) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


class BackgroundScheduler:
    """Evaluates due cron schedules, heartbeats, auto-discovery, federation push/pull, metrics & digests."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        vault: SecretVault,
        trigger_schedule_cb,
        *,
        agent_gateway=None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._vault = vault
        self._trigger_schedule = trigger_schedule_cb
        self._agent_gateway = agent_gateway
        self._task: asyncio.Task[None] | None = None
        self._child_tasks: set[asyncio.Task[None]] = set()
        self._active_bg_names: set[str] = set()
        self._stop = asyncio.Event()

    def start(self) -> None:
        if self._task is None and self._settings.scheduler_enabled:
            self._stop.clear()
            self._task = asyncio.create_task(self._loop(), name="lux-scheduler")

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        for child in list(self._child_tasks):
            child.cancel()
        if self._child_tasks:
            await asyncio.gather(*list(self._child_tasks), return_exceptions=True)
            self._child_tasks.clear()
        self._active_bg_names.clear()

    def _spawn_isolated(self, name: str, coro_factory) -> bool:
        """Run a periodic background job in an isolated task without blocking cron evaluation (B8)."""
        if name in self._active_bg_names:
            return False
        self._active_bg_names.add(name)

        async def _runner() -> None:
            try:
                await coro_factory()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Background task '%s' failed: %s", name, exc)
            finally:
                self._active_bg_names.discard(name)

        task = asyncio.create_task(_runner(), name=f"lux-bg-{name}")
        self._child_tasks.add(task)
        task.add_done_callback(self._child_tasks.discard)
        return True

    async def _loop(self) -> None:
        tick = 0
        while not self._stop.is_set():
            try:
                await self._check_schedules()
                if tick % 4 == 1:  # Every ~2 min check host heartbeats & disk alerts
                    self._spawn_isolated("heartbeats", self.check_host_heartbeats)
                if tick % 5 == 0:  # Every ~2.5 min sync direct-pull & push spoke relay
                    self._spawn_isolated("federation_pull", self._sync_federated_instances)
                    self._spawn_isolated("federation_push", self.push_spoke_to_hub_if_enabled)
                if tick % 10 == 2:  # Every ~5 min evaluate scheduled CIDR auto-discovery
                    self._spawn_isolated("discovery", self.check_network_discoveries)
                if tick % 20 == 3:  # Every ~10 min evaluate scheduled fleet digest & warranties
                    self._spawn_isolated("digest", self.check_fleet_digest)
                if tick % 120 == 0:  # Hourly metric sampling & retention prune
                    self._spawn_isolated("metrics", self.record_fleet_metrics)
                    self._spawn_isolated("retention", self._prune_retention)
            except Exception as exc:
                log.warning("Scheduler tick error: %s", exc)
            tick += 1
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=30.0)
            except TimeoutError:
                pass

    async def _check_schedules(self) -> None:
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            sched_ids = [
                sid
                for (sid,) in (
                    await session.execute(select(Schedule.id).where(Schedule.is_enabled.is_(True)))
                ).all()
            ]
        for sched_id in sched_ids:
            sched_name = sched_id
            async with self._session_factory() as session:
                try:
                    sched = await session.get(Schedule, sched_id)
                    if not sched or not sched.is_enabled:
                        continue
                    sched_name = sched.name
                    if sched.next_run_at is None:
                        sched.next_run_at = compute_next_run(sched.cron_expr, sched.timezone, now)
                        await session.commit()
                        continue
                    next_at = sched.next_run_at
                    if next_at.tzinfo is None:
                        next_at = next_at.replace(tzinfo=UTC)
                    if next_at <= now:
                        sched.last_run_at = now
                        sched.next_run_at = compute_next_run(sched.cron_expr, sched.timezone, now)
                        await session.commit()
                        task = asyncio.create_task(self._trigger_schedule(sched_id))
                        self._child_tasks.add(task)
                        task.add_done_callback(self._child_tasks.discard)
                except Exception as exc:
                    await session.rollback()
                    log.warning("Schedule '%s' evaluation failed: %s", sched_name, exc)

    async def check_host_heartbeats(self) -> dict[str, int]:
        """Check local hosts for online/offline transitions (2-strike anti-flap) and disk warnings."""
        now = datetime.now(UTC)
        stale_cutoff = now - timedelta(minutes=6)
        disk_alert_cooldown = now - timedelta(hours=24)
        checked = 0
        went_offline = 0

        async with self._session_factory() as session:
            hosts = (
                await session.execute(
                    select(Host).where(
                        Host.remote_instance_id.is_(None),
                        Host.status.in_(("active", "offline")),
                    )
                )
            ).scalars().all()
            if not hosts:
                return {"checked": 0, "went_offline": 0}

            branding = await load_branding(session, self._settings)

            # Probe SSH hosts concurrently with bounded semaphore
            sem = asyncio.Semaphore(16)

            async def _is_reachable(h: Host) -> bool:
                live_agent = (
                    self._agent_gateway.is_connected(h.id)
                    if self._agent_gateway is not None
                    else bool(h.agent_online)
                )
                if self._agent_gateway is not None and h.agent_online and not live_agent:
                    h.agent_online = False
                if h.transport_mode == "agent":
                    if live_agent:
                        return True
                    if h.last_seen_at:
                        seen = h.last_seen_at if h.last_seen_at.tzinfo else h.last_seen_at.replace(tzinfo=UTC)
                        return seen >= stale_cutoff
                    return False
                if h.transport_mode == "hybrid" and live_agent:
                    return True
                async with sem:
                    return await _tcp_probe(h.address, h.ssh_port or 22, timeout=2.5)

            results = await asyncio.gather(*(_is_reachable(h) for h in hosts), return_exceptions=True)

            for h, ok in zip(hosts, results, strict=False):
                checked += 1
                reachable = bool(ok is True)
                if reachable:
                    h.offline_strikes = 0
                    h.last_seen_at = now
                    if h.status == "offline":
                        h.status = "active"
                else:
                    h.offline_strikes = (h.offline_strikes or 0) + 1
                    if h.offline_strikes >= 2 and h.status != "offline":
                        h.status = "offline"
                        went_offline += 1
                        if not h.maintenance_mode:
                            await notify_event(
                                session,
                                self._vault,
                                branding,
                                event="host_offline",
                                title=f"Host Offline: {h.hostname}",
                                body=f"{h.hostname} ({h.address}) failed {h.offline_strikes} consecutive heartbeat checks.",
                            )

                # Disk space warning alert (>=85%, 24h cooldown, respects maintenance_mode)
                if (
                    not h.maintenance_mode
                    and h.disk_max_used_pct is not None
                    and h.disk_max_used_pct >= 85
                ):
                    last_al = h.last_disk_alert_at
                    if last_al and last_al.tzinfo is None:
                        last_al = last_al.replace(tzinfo=UTC)
                    if not last_al or last_al < disk_alert_cooldown:
                        h.last_disk_alert_at = now
                        await notify_event(
                            session,
                            self._vault,
                            branding,
                            event="disk_warning",
                            title=f"Low Disk Space: {h.hostname} ({h.disk_max_used_pct}%)",
                            body=f"Host {h.hostname} ({h.address}) has a volume at {h.disk_max_used_pct}% usage.",
                        )

            await session.commit()
        return {"checked": checked, "went_offline": went_offline}

    async def check_network_discoveries(self) -> int:
        """Run scheduled CIDR auto-discovery for networks with discovery_enabled & cron expression."""
        now = datetime.now(UTC)
        scanned_total = 0
        async with self._session_factory() as session:
            net_ids = [
                nid
                for (nid,) in (
                    await session.execute(select(Network.id).where(Network.discovery_enabled.is_(True)))
                ).all()
            ]
        for net_id in net_ids:
            net_name = net_id
            async with self._session_factory() as session:
                try:
                    net = await session.get(Network, net_id)
                    if not net or not net.cidrs:
                        continue
                    net_name = net.name
                    cron_expr = (net.discovery_cron or "").strip() or "0 */6 * * *"
                    last = net.last_scanned_at
                    if last and last.tzinfo is None:
                        last = last.replace(tzinfo=UTC)
                    due = last is None
                    if not due and last is not None:
                        nxt = compute_next_run(cron_expr, self._settings.default_timezone, base=last)
                        due = nxt <= now
                    if due:
                        found = await discover_network(session, net)
                        scanned_total += len(found)
                except Exception as exc:
                    await session.rollback()
                    log.debug("Scheduled discovery failed for network '%s': %s", net_name, exc)
        return scanned_total

    async def _sync_federated_instances(self) -> None:
        async with self._session_factory() as session:
            inst_ids = [
                iid
                for (iid,) in (
                    await session.execute(select(RemoteInstance.id).where(RemoteInstance.mode == "direct_pull"))
                ).all()
            ]
        for inst_id in inst_ids:
            inst_name = inst_id
            async with self._session_factory() as session:
                try:
                    inst = await session.get(RemoteInstance, inst_id)
                    if not inst:
                        continue
                    inst_name = inst.name
                    await pull_remote_instance(session, self._vault, inst)
                except Exception as exc:
                    await session.rollback()
                    log.debug("Federation sync failed for %s: %s", inst_name, exc)

    async def push_spoke_to_hub_if_enabled(self) -> bool:
        """If this Lux instance is configured as an outbound spoke, push its snapshot to the Hub."""
        async with self._session_factory() as session:
            enabled = await session.get(AppSetting, "spoke_hub_enabled")
            if not enabled or enabled.value != "true":
                return False
            hub_url_row = await session.get(AppSetting, "spoke_hub_url")
            tok_row = await session.get(AppSetting, "spoke_hub_token_enc")
            verify_row = await session.get(AppSetting, "spoke_hub_verify_tls")
            if not hub_url_row or not hub_url_row.value or not tok_row or not tok_row.value:
                return False
            try:
                raw_enc = base64.b64decode(tok_row.value.encode("ascii"))
                token = self._vault.decrypt_json(raw_enc, aad="app_settings:spoke_hub_token")["token"]
                branding = await load_branding(session, self._settings)
                await push_snapshot_to_hub(
                    session,
                    hub_url=hub_url_row.value,
                    spoke_token=token,
                    instance_name=branding.instance_name,
                    verify_tls=(verify_row.value != "false") if verify_row else True,
                )
                await self._upsert_setting(session, "spoke_last_push_at", datetime.now(UTC).isoformat())
                await self._upsert_setting(session, "spoke_last_error", "")
                await session.commit()
                return True
            except Exception as exc:
                await self._upsert_setting(session, "spoke_last_error", str(exc)[:300])
                await session.commit()
                log.debug("Spoke push failed: %s", exc)
                return False

    async def record_fleet_metrics(self) -> None:
        """Record a periodic fleet compliance sample for dashboard trend charts."""
        async with self._session_factory() as session:
            hosts = (
                await session.execute(select(Host).where(Host.status.in_(("active", "offline"))))
            ).scalars().all()
            total = len(hosts)
            compliant = sum(
                1 for h in hosts if h.pending_updates_count == 0 and not h.reboot_required and h.status != "offline"
            )
            pct = int(round((compliant / total) * 100)) if total else 100
            session.add(
                FleetMetricSample(
                    sampled_at=datetime.now(UTC),
                    total_hosts=total,
                    compliant_hosts=compliant,
                    pending_updates_total=sum(h.pending_updates_count for h in hosts),
                    reboot_required_count=sum(1 for h in hosts if h.reboot_required),
                    offline_count=sum(1 for h in hosts if h.status == "offline"),
                    compliance_pct=pct,
                )
            )
            await session.commit()

    async def check_fleet_digest(self) -> bool:
        """Send scheduled Fleet Health Digest & Warranty Expiry notifications when due."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            enabled = await session.get(AppSetting, "digest_enabled")
            if not enabled or enabled.value != "true":
                return False
            cron_row = await session.get(AppSetting, "digest_cron")
            last_row = await session.get(AppSetting, "digest_last_sent_at")
            cron_expr = (cron_row.value if cron_row and cron_row.value else "0 8 * * 1").strip()
            last_dt = None
            if last_row and last_row.value:
                try:
                    last_dt = datetime.fromisoformat(last_row.value)
                    if last_dt.tzinfo is None:
                        last_dt = last_dt.replace(tzinfo=UTC)
                except ValueError:
                    last_dt = None
            if last_dt is None:
                # Anchor first-run baseline to `now` so enabling digest waits until the next scheduled cron window.
                await self._upsert_setting(session, "digest_last_sent_at", now.isoformat())
                await session.commit()
                return False
            nxt = compute_next_run(cron_expr, self._settings.default_timezone, base=last_dt)
            if nxt > now:
                return False

            branding = await load_branding(session, self._settings)
            title, body = await build_fleet_digest_report(session, branding)
            await notify_event(session, self._vault, branding, event="fleet_digest", title=title, body=body)

            # Also emit warranty_expiring alert if any asset warranty expires within 30 days
            soon = date.today() + timedelta(days=30)
            hosts = (
                await session.execute(select(Host).where(Host.status.in_(("active", "offline"))))
            ).scalars().all()
            expiring = []
            for h in hosts:
                if h.warranty_expires and not h.maintenance_mode:
                    try:
                        if date.fromisoformat(h.warranty_expires) <= soon:
                            expiring.append(f"{h.hostname} ({h.warranty_expires})")
                    except ValueError:
                        pass
            if expiring:
                await notify_event(
                    session,
                    self._vault,
                    branding,
                    event="warranty_expiring",
                    title=f"Warranty Alert: {len(expiring)} asset(s) expiring soon",
                    body="\n".join(expiring),
                )

            await self._upsert_setting(session, "digest_last_sent_at", now.isoformat())
            await session.commit()
            return True

    async def _upsert_setting(self, session: AsyncSession, key: str, value: str) -> None:
        row = await session.get(AppSetting, key)
        if row:
            row.value = value
        else:
            session.add(AppSetting(key=key, value=value))

    async def _prune_retention(self) -> None:
        cutoff = datetime.now(UTC) - timedelta(days=self._settings.retention_days)
        audit_cutoff = datetime.now(UTC) - timedelta(days=self._settings.audit_retention_days)
        async with self._session_factory() as session:
            await session.execute(delete(InventorySnapshot).where(InventorySnapshot.collected_at < cutoff))
            await session.execute(delete(JobRun).where(JobRun.started_at < cutoff))
            await session.execute(delete(AuditEvent).where(AuditEvent.timestamp < audit_cutoff))
            await session.execute(delete(FleetMetricSample).where(FleetMetricSample.sampled_at < cutoff))
            await session.commit()
