"""Lightweight SQLite-backed async cron scheduler, federation poller, and retention pruner."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from croniter import croniter
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from lux.config import Settings
from lux.db.models import AuditEvent, InventorySnapshot, JobRun, RemoteInstance, Schedule
from lux.security.vault import SecretVault
from lux.transport.federation import pull_remote_instance

log = logging.getLogger("lux.scheduler")


def compute_next_run(cron_expr: str, tz_name: str = "UTC", base: datetime | None = None) -> datetime:
    tz = ZoneInfo(tz_name or "UTC")
    ref = (base or datetime.now(UTC)).astimezone(tz)
    nxt = croniter(cron_expr, ref).get_next(datetime)
    return nxt.astimezone(UTC)


class BackgroundScheduler:
    """Evaluates due cron schedules, polls federated instances, and prunes old records."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        vault: SecretVault,
        trigger_schedule_cb,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._vault = vault
        self._trigger_schedule = trigger_schedule_cb
        self._task: asyncio.Task[None] | None = None
        self._child_tasks: set[asyncio.Task[None]] = set()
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

    async def _loop(self) -> None:
        tick = 0
        while not self._stop.is_set():
            try:
                await self._check_schedules()
                if tick % 5 == 0:  # Every ~2.5 min sync direct-pull federated instances
                    await self._sync_federated_instances()
                if tick % 120 == 0:  # Hourly retention prune
                    await self._prune_retention()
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
            schedules = (await session.execute(select(Schedule).where(Schedule.is_enabled.is_(True)))).scalars().all()
            for sched in schedules:
                try:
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
                        task = asyncio.create_task(self._trigger_schedule(sched.id))
                        self._child_tasks.add(task)
                        task.add_done_callback(self._child_tasks.discard)
                except Exception as exc:
                    await session.rollback()
                    log.warning("Schedule '%s' evaluation failed: %s", sched.name, exc)

    async def _sync_federated_instances(self) -> None:
        async with self._session_factory() as session:
            instances = (
                await session.execute(select(RemoteInstance).where(RemoteInstance.mode == "direct_pull"))
            ).scalars().all()
            for inst in instances:
                try:
                    await pull_remote_instance(session, self._vault, inst)
                except Exception as exc:
                    log.debug("Federation sync failed for %s: %s", inst.name, exc)

    async def _prune_retention(self) -> None:
        cutoff = datetime.now(UTC) - timedelta(days=self._settings.retention_days)
        async with self._session_factory() as session:
            await session.execute(delete(InventorySnapshot).where(InventorySnapshot.collected_at < cutoff))
            await session.execute(delete(JobRun).where(JobRun.started_at < cutoff))
            await session.execute(delete(AuditEvent).where(AuditEvent.timestamp < cutoff))
            await session.commit()
