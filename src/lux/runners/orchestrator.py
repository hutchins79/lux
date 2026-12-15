"""Hybrid Job Orchestrator: routes SSH, compiled lux-agent, and federated runs with SSE streaming."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.collectors.ingest import ingest_host_inventory, parse_collector_json
from lux.collectors.linux import LINUX_INVENTORY_SH
from lux.collectors.windows import WINDOWS_INVENTORY_PS1
from lux.config import Settings
from lux.db.models import (
    Artifact,
    Credential,
    CustomProbe,
    Host,
    HostFact,
    HostRunResult,
    JobRun,
    JobTemplate,
    Network,
    PatchChain,
    PatchChainStep,
    ProxmoxServer,
    RemoteInstance,
)
from lux.notifications.dispatcher import notify_event
from lux.runners.linux_update import build_linux_update_script
from lux.runners.maintenance import build_docker_update_script, build_linux_cleanup_script
from lux.runners.patch_chain import (
    build_package_install_command,
    build_qbd_post_hook_ps1,
    build_qbd_pre_hook_ps1,
    compute_missing_chain_steps,
)
from lux.runners.win_update import build_windows_update_script
from lux.security.hostkeys import HostKeyMismatchError
from lux.security.vault import SecretVault
from lux.transport.agent_hub import AgentGateway, PendingAgentJob
from lux.transport.federation import fetch_remote_run, trigger_remote_job
from lux.transport.proxmox import ProxmoxClient
from lux.transport.ssh_client import (
    SSHSessionManager,
    encode_powershell_command,
    resolve_host_credential,
)

log = logging.getLogger("lux.orchestrator")


def _build_reboot_script(os_family: str, *, use_sudo: bool = True) -> str:
    """Build an OS reboot script that returns cleanly before shutdown and emits LUX_REBOOT_INITIATED=true."""
    if os_family == "windows":
        return (
            "Write-Output '[lux] Initiating controlled Windows restart in 5 seconds...'\n"
            'shutdown.exe /r /t 5 /c "Lux administrator-initiated reboot"\n'
            "if ($LASTEXITCODE -eq 0) { Write-Output 'LUX_REBOOT_INITIATED=true' } else { exit $LASTEXITCODE }\n"
        )
    sudo = "sudo -n " if use_sudo else ""
    return (
        "set -eu\n"
        'export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"\n'
        f'SUDO="{sudo}"\n'
        'if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi\n'
        'if [ -n "$SUDO" ]; then sudo -n true || { echo "[lux] ERROR: passwordless sudo required to reboot." >&2; exit 1; }; fi\n'
        'REBOOT_BIN=$(command -v reboot || true)\n'
        'if [ -z "$REBOOT_BIN" ]; then echo "[lux] ERROR: reboot command not found." >&2; exit 1; fi\n'
        'echo "[lux] Initiating controlled Linux restart in 5 seconds..."\n'
        'if [ -n "$SUDO" ]; then\n'
        '  nohup sh -c \'sleep 5; sudo -n "$1"\' _ "$REBOOT_BIN" </dev/null >/dev/null 2>&1 &\n'
        'else\n'
        '  nohup sh -c \'sleep 5; "$1"\' _ "$REBOOT_BIN" </dev/null >/dev/null 2>&1 &\n'
        'fi\n'
        'echo "LUX_REBOOT_INITIATED=true"\n'
    )


class JobOrchestrator:
    """Executes fleet jobs with per-host locks, Canary/Serial/Parallel rollouts, and SSE logs."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        vault: SecretVault,
        agent_gateway: AgentGateway,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._vault = vault
        self._ssh = SSHSessionManager(vault)
        self._agent_gateway = agent_gateway
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}
        self._canary_gates: dict[str, asyncio.Event] = {}
        self._canary_cancelled: set[str] = set()
        self._cancelled_runs: set[str] = set()
        self._active_host_tasks: dict[str, set[asyncio.Task[Any]]] = {}
        self._active_agent_results: dict[str, set[tuple[str, str]]] = {}
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def _lock_for_host(self, host_id: str) -> asyncio.Lock:
        lock = self._host_locks.get(host_id)
        if lock is None:
            lock = asyncio.Lock()
            self._host_locks[host_id] = lock
        return lock

    async def publish_event(self, run_id: str, event: dict[str, Any]) -> None:
        for q in list(self._subscribers.get(run_id, [])):
            await q.put(event)

    async def subscribe(self, run_id: str) -> AsyncIterator[str]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers.setdefault(run_id, []).append(q)
        try:
            yield f"event: ready\ndata: {json.dumps({'run_id': run_id})}\n\n"
            # Catch-up check: if the run already finished (or paused at canary) before SSE connected,
            # replay stored logs and terminal events immediately instead of hanging on keepalives.
            async with self._session_factory() as session:
                run = (
                    await session.execute(
                        select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
                    )
                ).scalar_one_or_none()
                if run and run.status in ("succeeded", "failed", "partial", "cancelled", "interrupted", "pending_approval"):
                    for r in run.results:
                        if r.stdout_log:
                            ev = {"type": "log", "result_id": r.id, "stream": "stdout", "line": r.stdout_log}
                            yield f"event: log\ndata: {json.dumps(ev)}\n\n"
                        if r.stderr_log:
                            ev = {"type": "log", "result_id": r.id, "stream": "stderr", "line": r.stderr_log}
                            yield f"event: log\ndata: {json.dumps(ev)}\n\n"
                        hf = {
                            "type": "host_finished",
                            "result_id": r.id,
                            "hostname": r.hostname,
                            "status": r.status,
                            "exit_code": r.exit_code,
                        }
                        yield f"event: host_finished\ndata: {json.dumps(hf)}\n\n"
                    rf = {"type": "run_finished", "status": run.status}
                    yield f"event: run_finished\ndata: {json.dumps(rf)}\n\n"
                    return
                if run and run.status == "paused_canary":
                    cp = {"type": "canary_paused", "message": "Canary succeeded. Approve to continue."}
                    yield f"event: canary_paused\ndata: {json.dumps(cp)}\n\n"
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield f"event: {ev.get('type', 'update')}\ndata: {json.dumps(ev)}\n\n"
                    if ev.get("type") == "run_finished":
                        break
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            subs = self._subscribers.get(run_id, [])
            if q in subs:
                subs.remove(q)

    def approve_canary(self, run_id: str) -> bool:
        gate = self._canary_gates.get(run_id)
        if gate:
            gate.set()
            return True
        return False

    def cancel_canary(self, run_id: str) -> bool:
        gate = self._canary_gates.get(run_id)
        if not gate:
            return False
        self._canary_cancelled.add(run_id)
        self._cancelled_runs.add(run_id)
        gate.set()
        return True

    async def cancel_run(self, run_id: str) -> bool:
        """Abort an in-progress or canary-paused run: skip queued hosts, cancel active SSH/agent jobs."""
        active_tasks = list(self._active_host_tasks.get(run_id) or [])
        active_agents = list(self._active_agent_results.get(run_id) or [])
        has_gate = run_id in self._canary_gates

        is_active_in_db = False
        async with self._session_factory() as session:
            run = await session.get(JobRun, run_id)
            if run and run.status in ("running", "queued", "paused_canary"):
                is_active_in_db = True

        if not (active_tasks or active_agents or has_gate or is_active_in_db):
            return False

        self._cancelled_runs.add(run_id)
        if has_gate:
            self.cancel_canary(run_id)

        for host_id, result_id in active_agents:
            await self._agent_gateway.cancel_job(host_id, result_id, reason="Run cancelled by operator.")

        for task in active_tasks:
            if not task.done():
                task.cancel()

        await self.publish_event(
            run_id,
            {"type": "run_cancelling", "message": "Cancellation requested by operator..."},
        )
        return True

    async def create_and_start_run(
        self,
        *,
        host_ids: list[str],
        job_type: str,
        job_name: str,
        config: dict[str, Any] | None = None,
        job_template_id: str | None = None,
        triggered_by: str = "operator",
        rollout_strategy: str = "parallel",
        max_concurrency: int = 4,
        snapshot_before_run: bool = False,
        snapshot_retention: int = 2,
    ) -> str:
        """Create JobRun + HostRunResult rows and launch background execution."""
        async with self._session_factory() as session:
            hosts = (await session.execute(select(Host).where(Host.id.in_(host_ids)))).scalars().all()
            if not hosts:
                raise ValueError("No valid target hosts selected.")

            run = JobRun(
                job_template_id=job_template_id,
                job_name=job_name,
                job_type=job_type,
                triggered_by=triggered_by,
                rollout_strategy=rollout_strategy,
                status="running",
                config_snapshot={
                    **(config or {}),
                    "snapshot_before_run": snapshot_before_run,
                    "snapshot_retention": snapshot_retention,
                    "max_concurrency": max_concurrency,
                },
                summary={"total": len(hosts), "succeeded": 0, "failed": 0, "skipped": 0},
            )
            session.add(run)
            await session.flush()

            result_map: list[tuple[str, str]] = []
            for h in hosts:
                transport = self._pick_transport(h)
                res = HostRunResult(
                    job_run_id=run.id,
                    host_id=h.id,
                    hostname=h.hostname,
                    transport_used=transport,
                    status="pending",
                )
                session.add(res)
                await session.flush()
                result_map.append((res.id, h.id))

            await session.commit()
            run_id = run.id

        task = asyncio.create_task(
            self._execute_run(
                run_id=run_id,
                result_map=result_map,
                job_type=job_type,
                config=config or {},
                rollout_strategy=rollout_strategy,
                max_concurrency=max(1, max_concurrency),
                snapshot_before_run=snapshot_before_run,
                snapshot_retention=snapshot_retention,
            ),
            name=f"lux-run-{run_id[:8]}",
        )
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return run_id

    async def start_from_template(
        self,
        template_id: str,
        *,
        target_selector: dict[str, Any],
        triggered_by: str = "operator",
    ) -> str:
        async with self._session_factory() as session:
            tpl = await session.get(JobTemplate, template_id)
            if not tpl:
                raise ValueError("Job template not found.")
            host_ids = await self.resolve_targets(session, target_selector, os_filter=tpl.os_filter)
            if not host_ids:
                raise ValueError("No active hosts matched the target selector.")
            return await self.create_and_start_run(
                host_ids=host_ids,
                job_type=tpl.job_type,
                job_name=tpl.name,
                config=tpl.config or {},
                job_template_id=tpl.id,
                triggered_by=triggered_by,
                rollout_strategy=tpl.rollout_strategy,
                max_concurrency=tpl.max_concurrency,
                snapshot_before_run=tpl.snapshot_before_run,
                snapshot_retention=tpl.snapshot_retention,
            )

    async def resolve_targets(
        self,
        session: AsyncSession,
        selector: dict[str, Any],
        *,
        os_filter: str = "any",
    ) -> list[str]:
        query = select(Host).where(Host.status.in_(("active", "offline")))
        if "host_ids" in selector:
            if not selector["host_ids"]:
                return []
            query = query.where(Host.id.in_(selector["host_ids"]))
        if selector.get("network_ids"):
            query = query.where(Host.network_id.in_(selector["network_ids"]))
        if selector.get("instance_ids"):
            ids = selector["instance_ids"]
            if "local" in ids:
                remote_ids = [x for x in ids if x != "local"]
                if remote_ids:
                    query = query.where(Host.remote_instance_id.is_(None) | Host.remote_instance_id.in_(remote_ids))
                else:
                    query = query.where(Host.remote_instance_id.is_(None))
            else:
                query = query.where(Host.remote_instance_id.in_(ids))
        if os_filter in ("windows", "linux"):
            query = query.where(Host.os_family == os_filter)
        elif selector.get("os_family") in ("windows", "linux"):
            query = query.where(Host.os_family == selector["os_family"])

        hosts = (await session.execute(query)).scalars().all()
        req_tags = set(selector.get("tags") or [])
        if req_tags:
            hosts = [h for h in hosts if req_tags.issubset(set(h.tags or []))]
        return [h.id for h in hosts]

    async def preview_run(
        self,
        *,
        job_type: str,
        target_selector: dict[str, Any],
        os_filter: str = "any",
        config: dict[str, Any] | None = None,
        snapshot_before_run: bool = False,
    ) -> dict[str, Any]:
        """Pre-flight Dry-Run preview: resolve target hosts, credential tiers, snapshots, and chain steps."""
        cfg = config or {}
        async with self._session_factory() as session:
            host_ids = await self.resolve_targets(session, target_selector, os_filter=os_filter)
            if not host_ids:
                return {"total": 0, "targets": [], "job_type": job_type}
            hosts = (
                await session.execute(
                    select(Host)
                    .options(selectinload(Host.facts), selectinload(Host.remote_instance), selectinload(Host.network))
                    .where(Host.id.in_(host_ids))
                    .order_by(Host.hostname)
                )
            ).scalars().all()

            chain = None
            if job_type == "patch_chain" and cfg.get("chain_id"):
                chain = (
                    await session.execute(
                        select(PatchChain)
                        .options(selectinload(PatchChain.steps).selectinload(PatchChainStep.artifact))
                        .where(PatchChain.id == str(cfg["chain_id"]))
                    )
                ).scalar_one_or_none()

            rows: list[dict[str, Any]] = []
            for h in hosts:
                transport = self._pick_transport(h)
                cred_label = "—"
                cred_error = ""
                if transport == "federation":
                    cred_label = f"Federated ({h.remote_instance.name if h.remote_instance else 'remote'})"
                elif transport == "agent":
                    cred_label = f"Compiled Agent ({'online' if self._agent_gateway.is_connected(h.id) else 'offline queue'})"
                else:
                    try:
                        cred = await resolve_host_credential(session, self._vault, h)
                        cred_label = cred.audit_label
                    except Exception as exc:
                        cred_label = "Missing Credential"
                        cred_error = str(exc)

                chain_steps: list[str] = []
                if chain:
                    fact = next((f for f in h.facts if f.probe_slug == chain.probe_slug), None)
                    cur_ver = (fact.data or {}).get("release_level") if fact else None
                    missing = compute_missing_chain_steps(chain.steps, cur_ver)
                    chain_steps = [s.target_version for s in missing]

                rows.append(
                    {
                        "host_id": h.id,
                        "hostname": h.hostname,
                        "address": h.address,
                        "os_family": h.os_family,
                        "status": h.status,
                        "transport": transport,
                        "credential": cred_label,
                        "credential_error": cred_error,
                        "will_snapshot": bool(
                            snapshot_before_run and h.proxmox_server_id and h.proxmox_node and h.proxmox_vmid
                        ),
                        "chain_steps": chain_steps,
                    }
                )
            return {"total": len(rows), "targets": rows, "job_type": job_type}

    async def test_host_connection(self, host_id: str) -> dict[str, Any]:
        """Run a lightweight 1-click connectivity & auth check without creating a job run."""
        async with self._session_factory() as session:
            host = await session.get(Host, host_id)
            if not host:
                return {"ok": False, "detail": "Host not found."}
            if host.remote_instance_id:
                inst = await session.get(RemoteInstance, host.remote_instance_id)
                return {
                    "ok": bool(inst and inst.status == "online"),
                    "transport": "federation",
                    "detail": f"Federated via '{inst.name}' (status={inst.status})" if inst else "Invalid instance",
                }
            transport = self._pick_transport(host)
            if transport == "agent":
                online = self._agent_gateway.is_connected(host.id)
                return {
                    "ok": online,
                    "transport": "agent",
                    "detail": (
                        f"Compiled agent v{host.agent_version or '?'} connected over live SSE stream."
                        if online
                        else "Compiled agent is currently offline (jobs will queue until next check-in)."
                    ),
                }
            try:
                cred = await resolve_host_credential(session, self._vault, host)
                cmd = "hostname" if host.os_family == "linux" else encode_powershell_command("$env:COMPUTERNAME")
                cmd_res = await self._ssh.run_command(host, cred, cmd, timeout=15)
                if cmd_res.host_key_check and cmd_res.host_key_check.newly_pinned:
                    host.ssh_host_key = cmd_res.host_key_check.pinned_key
                host.last_seen_at = datetime.now(UTC)
                host.offline_strikes = 0
                if host.status == "offline":
                    host.status = "active"
                await session.commit()
                if cmd_res.exit_code == 0:
                    return {
                        "ok": True,
                        "transport": "ssh",
                        "credential": cred.audit_label,
                        "detail": f"SSH OK via {cred.audit_label} -> remote host '{cmd_res.stdout.strip()}'",
                    }
                return {
                    "ok": False,
                    "transport": "ssh",
                    "credential": cred.audit_label,
                    "detail": f"SSH command exited {cmd_res.exit_code}: {cmd_res.stderr.strip()[:200]}",
                }
            except Exception as exc:
                return {"ok": False, "transport": "ssh", "detail": str(exc)[:300]}

    def _pick_transport(self, host: Host) -> str:
        if host.remote_instance_id:
            return "federation"
        if host.transport_mode == "agent":
            return "agent"
        if host.transport_mode == "hybrid" and self._agent_gateway.is_connected(host.id):
            return "agent"
        return "ssh"

    async def _execute_run(
        self,
        *,
        run_id: str,
        result_map: list[tuple[str, str]],
        job_type: str,
        config: dict[str, Any],
        rollout_strategy: str,
        max_concurrency: int,
        snapshot_before_run: bool,
        snapshot_retention: int,
    ) -> None:
        try:
            if rollout_strategy == "canary" and len(result_map) > 1:
                first = result_map[0]
                rest = result_map[1:]
                ok = await self._run_single_host(
                    run_id, first[0], first[1], job_type, config, snapshot_before_run, snapshot_retention
                )
                if not ok:
                    await self._mark_remaining_skipped(run_id, rest, "Canary host failed; halted rollout.")
                else:
                    gate = asyncio.Event()
                    self._canary_gates[run_id] = gate
                    async with self._session_factory() as session:
                        run = await session.get(JobRun, run_id)
                        if run:
                            run.status = "paused_canary"
                            await session.commit()
                    await self.publish_event(
                        run_id, {"type": "canary_paused", "message": "Canary succeeded. Approve to continue."}
                    )
                    await gate.wait()
                    self._canary_gates.pop(run_id, None)
                    if run_id in self._canary_cancelled:
                        self._canary_cancelled.discard(run_id)
                        await self._mark_remaining_skipped(run_id, rest, "Cancelled at canary gate.")
                    else:
                        async with self._session_factory() as session:
                            run = await session.get(JobRun, run_id)
                            if run:
                                run.status = "running"
                                await session.commit()
                        await self._run_batch(
                            run_id, rest, job_type, config, max_concurrency, snapshot_before_run, snapshot_retention
                        )
            elif rollout_strategy == "serial":
                for idx, (res_id, host_id) in enumerate(result_map):
                    if run_id in self._cancelled_runs:
                        await self._mark_remaining_skipped(
                            run_id, result_map[idx:], "Cancelled by operator before starting."
                        )
                        break
                    await self._run_single_host(
                        run_id, res_id, host_id, job_type, config, snapshot_before_run, snapshot_retention
                    )
            else:
                await self._run_batch(
                    run_id, result_map, job_type, config, max_concurrency, snapshot_before_run, snapshot_retention
                )
        finally:
            await self._finalize_run(run_id)

    async def _run_batch(
        self,
        run_id: str,
        items: list[tuple[str, str]],
        job_type: str,
        config: dict[str, Any],
        max_concurrency: int,
        snapshot_before_run: bool,
        snapshot_retention: int,
    ) -> None:
        sem = asyncio.Semaphore(max_concurrency)

        async def _worker(res_id: str, host_id: str) -> None:
            if run_id in self._cancelled_runs:
                await self._mark_remaining_skipped(
                    run_id, [(res_id, host_id)], "Cancelled by operator before starting."
                )
                return
            async with sem:
                if run_id in self._cancelled_runs:
                    await self._mark_remaining_skipped(
                        run_id, [(res_id, host_id)], "Cancelled by operator before starting."
                    )
                    return
                await self._run_single_host(
                    run_id, res_id, host_id, job_type, config, snapshot_before_run, snapshot_retention
                )

        tasks: list[asyncio.Task[Any]] = []
        bucket = self._active_host_tasks.setdefault(run_id, set())
        for r, h in items:
            t = asyncio.create_task(_worker(r, h))
            bucket.add(t)
            t.add_done_callback(bucket.discard)
            tasks.append(t)
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _mark_remaining_skipped(self, run_id: str, items: list[tuple[str, str]], reason: str) -> None:
        async with self._session_factory() as session:
            for res_id, _ in items:
                row = await session.get(HostRunResult, res_id)
                if row:
                    row.status = "skipped"
                    row.stderr_log = reason
                    row.finished_at = datetime.now(UTC)
                    await self.publish_event(
                        run_id,
                        {
                            "type": "host_finished",
                            "result_id": res_id,
                            "hostname": row.hostname,
                            "status": "skipped",
                        },
                    )
            await session.commit()

    async def _run_single_host(
        self,
        run_id: str,
        result_id: str,
        host_id: str,
        job_type: str,
        config: dict[str, Any],
        snapshot_before_run: bool,
        snapshot_retention: int,
    ) -> bool:
        if run_id in self._cancelled_runs:
            await self._mark_remaining_skipped(
                run_id, [(result_id, host_id)], "Cancelled by operator before starting."
            )
            return False
        cur_task = asyncio.current_task()
        bucket = self._active_host_tasks.setdefault(run_id, set())
        if cur_task is not None:
            bucket.add(cur_task)
        try:
            async with self._lock_for_host(host_id):
                if run_id in self._cancelled_runs:
                    await self._mark_remaining_skipped(
                        run_id, [(result_id, host_id)], "Cancelled by operator before starting."
                    )
                    return False
                async with self._session_factory() as session:
                    host = await session.get(Host, host_id)
                    res = await session.get(HostRunResult, result_id)
                    if not host or not res:
                        return False

                    host_name = host.hostname
                    res.status = "running"
                    res.started_at = datetime.now(UTC)
                    await session.commit()
                    await self.publish_event(
                        run_id,
                        {"type": "host_started", "result_id": result_id, "hostname": host_name},
                    )

                    stdout_buf: list[str] = []
                    stderr_buf: list[str] = []

                    async def _append_out(line: str) -> None:
                        stdout_buf.append(line)
                        await self.publish_event(
                            run_id, {"type": "log", "result_id": result_id, "stream": "stdout", "line": line}
                        )

                    async def _append_err(line: str) -> None:
                        stderr_buf.append(line)
                        await self.publish_event(
                            run_id, {"type": "log", "result_id": result_id, "stream": "stderr", "line": line}
                        )

                    try:
                        # 1. Optional Proxmox pre-patch VM snapshot
                        if snapshot_before_run and host.proxmox_server_id and host.proxmox_node and host.proxmox_vmid:
                            snap = await self._maybe_snapshot_vm(session, host, run_id, snapshot_retention, _append_out)
                            res.snapshot_name = snap
                            await session.commit()

                        transport = self._pick_transport(host)
                        res.transport_used = transport

                        agent_rebooted = False
                        fed_pending_approval = False
                        if transport == "federation":
                            exit_code, fed_pending_approval = await self._run_via_federation(
                                session, host, job_type, config, _append_out, _append_err
                            )
                        elif transport == "agent":
                            res.credential_used = f"lux-agent ({host.agent_version or 'enrolled'})"
                            exit_code, agent_rebooted = await self._run_via_agent(
                                session, run_id, result_id, host, job_type, config, stdout_buf, stderr_buf, _append_out
                            )
                        else:
                            exit_code = await self._run_via_ssh(
                                session, run_id, host, res, job_type, config, _append_out, _append_err
                            )

                        full_out = "".join(stdout_buf)
                        res.stdout_log = full_out
                        res.stderr_log = "".join(stderr_buf)
                        res.exit_code = None if fed_pending_approval else exit_code
                        res.rebooted = agent_rebooted or ("lux_reboot_initiated=true" in full_out.lower())

                        # Post-reboot verification wait loop & automatic inventory re-scan (#27, #51)
                        if (
                            not fed_pending_approval
                            and exit_code == 0
                            and res.rebooted
                            and bool(config.get("verify_after_reboot", True))
                            and transport in ("ssh", "agent")
                            and (
                                job_type == "reboot"
                                or (
                                    job_type in ("os_update", "package", "patch_chain")
                                    and str(config.get("reboot_policy", "never")) == "if_required"
                                )
                            )
                        ):
                            await self._post_reboot_verify(
                                session, run_id, host, res, transport, config, _append_out, _append_err
                            )
                            res.stdout_log = "".join(stdout_buf)
                            res.stderr_log = "".join(stderr_buf)

                        if fed_pending_approval:
                            res.status = "pending_approval"
                        elif run_id in self._cancelled_runs and exit_code != 0:
                            res.status = "cancelled"
                        else:
                            res.status = "succeeded" if exit_code == 0 else "failed"

                        if not fed_pending_approval and exit_code == 0 and job_type == "offboard":
                            if bool(config.get("revoke_agent_on_success", False)) or bool(
                                config.get("delete_host_on_success", False)
                            ):
                                host.agent_token_hash = None
                                host.agent_online = False
                                if host.transport_mode != "ssh":
                                    host.transport_mode = "ssh"
                                await self._agent_gateway.disconnect(host_id)
                            if bool(config.get("delete_host_on_success", False)):
                                await _append_out(f"\n[lux] Removed host '{host_name}' from Lux inventory.\n")
                                res.stdout_log = "".join(stdout_buf)
                                res.host_id = None
                                await session.delete(host)

                        res.finished_at = datetime.now(UTC)
                        await session.commit()
                        await self.publish_event(
                            run_id,
                            {
                                "type": "host_finished",
                                "result_id": result_id,
                                "hostname": host_name,
                                "status": res.status,
                                "exit_code": res.exit_code,
                            },
                        )
                        return res.status == "succeeded"

                    except asyncio.CancelledError:
                        await session.rollback()
                        res = await session.get(HostRunResult, result_id)
                        if res:
                            res.status = "cancelled"
                            res.exit_code = 130
                            res.stdout_log = "".join(stdout_buf)
                            res.stderr_log = "".join(stderr_buf) + "\nCancelled by operator.\n"
                            res.finished_at = datetime.now(UTC)
                            await session.commit()
                        await self.publish_event(
                            run_id,
                            {
                                "type": "host_finished",
                                "result_id": result_id,
                                "hostname": host_name,
                                "status": "cancelled",
                                "exit_code": 130,
                            },
                        )
                        return False
                    except HostKeyMismatchError as exc:
                        await session.rollback()
                        res = await session.get(HostRunResult, result_id)
                        if res:
                            res.status = "failed"
                            res.exit_code = 255
                            res.stdout_log = "".join(stdout_buf)
                            res.stderr_log = "".join(stderr_buf) + f"\n{exc}\n"
                            res.finished_at = datetime.now(UTC)
                            await session.commit()
                        branding = await load_branding(session, self._settings)
                        await notify_event(
                            session,
                            self._vault,
                            branding,
                            event="host_key_changed",
                            title=f"SSH Host Key Mismatch: {host_name}",
                            body=str(exc),
                        )
                        await self.publish_event(
                            run_id,
                            {"type": "host_finished", "result_id": result_id, "hostname": host_name, "status": "failed", "exit_code": 255},
                        )
                        return False
                    except Exception as exc:
                        await session.rollback()
                        res = await session.get(HostRunResult, result_id)
                        if res:
                            res.status = "failed"
                            res.exit_code = 1
                            res.stdout_log = "".join(stdout_buf)
                            err_text = str(exc) or type(exc).__name__
                            res.stderr_log = "".join(stderr_buf) + f"\nERROR: {err_text}\n"
                            res.finished_at = datetime.now(UTC)
                            await session.commit()
                        await self.publish_event(
                            run_id,
                            {
                                "type": "host_finished",
                                "result_id": result_id,
                                "hostname": host_name,
                                "status": "failed",
                                "exit_code": 1,
                                "error": str(exc) or type(exc).__name__,
                            },
                        )
                        return False
        finally:
            if cur_task is not None:
                bucket.discard(cur_task)

    async def _maybe_snapshot_vm(
        self,
        session: AsyncSession,
        host: Host,
        run_id: str,
        retention: int,
        log_out,
    ) -> str | None:
        pve_srv = await session.get(ProxmoxServer, host.proxmox_server_id)
        if not pve_srv or not pve_srv.credential_id:
            return None
        cred = await session.get(Credential, pve_srv.credential_id)
        if not cred:
            return None
        sec = self._vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
        client = ProxmoxClient(pve_srv.api_url, sec["api_token"], verify_tls=pve_srv.verify_tls)
        ts = datetime.now(UTC).strftime("%Y%m%d%H%M")
        snap_name = f"lux-{run_id[:6]}-{ts}"
        await log_out(f"[proxmox] Creating pre-patch snapshot '{snap_name}' on {host.proxmox_node}/vm/{host.proxmox_vmid}...\n")
        await client.create_snapshot(host.proxmox_node, int(host.proxmox_vmid), snap_name)
        pruned = await client.prune_lux_snapshots(host.proxmox_node, int(host.proxmox_vmid), keep=retention)
        if pruned:
            await log_out(f"[proxmox] Pruned old snapshots: {', '.join(pruned)}\n")
        return snap_name

    async def _run_via_federation(
        self,
        session: AsyncSession,
        host: Host,
        job_type: str,
        config: dict[str, Any],
        log_out,
        log_err,
    ) -> tuple[int, bool]:
        inst = await session.get(RemoteInstance, host.remote_instance_id)
        if not inst or not host.remote_host_id:
            raise RuntimeError("Invalid federated host reference.")
        await log_out(f"[federation] Dispatching '{job_type}' to remote instance '{inst.name}'...\n")
        resp = await trigger_remote_job(
            self._vault,
            inst,
            remote_host_id=host.remote_host_id,
            job_type=job_type,
            config=config,
        )
        if resp.get("status") == "pending_approval":
            await log_out(
                f"[federation] Queued for human approval on '{inst.name}' "
                f"(approval_id={resp.get('approval_id')}). Approve on the remote instance to execute.\n"
            )
            return 0, True
        remote_run_id = str(resp.get("run_id") or "")
        await log_out(f"[federation] Remote run started: {remote_run_id or 'ok'}\n")
        if not remote_run_id:
            return 0, False

        # Poll remote run until completion and proxy stdout/stderr logs back into Hub console (#20)
        seen_out_len = 0
        seen_err_len = 0
        poll_errors = 0
        deadline = asyncio.get_running_loop().time() + int(config.get("timeout", 900))
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(2.0)
            try:
                rinfo = await fetch_remote_run(self._vault, inst, remote_run_id)
                poll_errors = 0
            except Exception as exc:
                poll_errors += 1
                await log_err(f"[federation] Error polling remote run (attempt {poll_errors}/3): {exc}\n")
                if poll_errors >= 3:
                    return 1, False
                continue
            results = rinfo.get("results") or []
            if results:
                out_text = str(results[0].get("stdout_log") or "")
                if len(out_text) > seen_out_len:
                    await log_out(out_text[seen_out_len:])
                    seen_out_len = len(out_text)
                err_text = str(results[0].get("stderr_log") or "")
                if len(err_text) > seen_err_len:
                    await log_err(err_text[seen_err_len:])
                    seen_err_len = len(err_text)
            st = str(rinfo.get("status") or "")
            if st in ("succeeded", "failed", "partial", "cancelled", "interrupted"):
                await log_out(f"[federation] Remote run finished: {st}\n")
                if results and results[0].get("exit_code") is not None:
                    return int(results[0]["exit_code"]), False
                return (0 if st == "succeeded" else 1), False
        await log_err("[federation] Timed out waiting for remote run status.\n")
        return 124, False

    async def _post_reboot_verify(
        self,
        session: AsyncSession,
        run_id: str,
        host: Host,
        res: HostRunResult,
        transport: str,
        config: dict[str, Any],
        log_out,
        log_err,
    ) -> None:
        """Wait for a rebooted host to go down, come back online, and trigger an automatic verification scan."""
        wait_timeout = int(config.get("reboot_wait_timeout", 300))
        default_delay = 70 if host.os_family == "linux" else 20
        initial_delay = int(config.get("reboot_initial_delay", default_delay))
        await log_out(
            f"[reboot-verify] Host reboot initiated; waiting {initial_delay}s for shutdown before polling reconnect (max {wait_timeout}s)...\n"
        )
        await asyncio.sleep(max(0, initial_delay))

        async def _probe_up() -> bool:
            if transport == "agent":
                return self._agent_gateway.is_connected(host.id)
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host.address, host.ssh_port or 22), timeout=3.0
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return True
            except Exception:
                return False

        # Observe host going offline (up to 45s) if shutdown is still in progress so we don't scan pre-reboot.
        down_deadline = asyncio.get_running_loop().time() + 45
        while asyncio.get_running_loop().time() < down_deadline:
            if not await _probe_up():
                await log_out("[reboot-verify] Confirmed host disconnected for reboot; waiting for return...\n")
                break
            await asyncio.sleep(3.0)

        deadline = asyncio.get_running_loop().time() + wait_timeout
        came_back = False
        while asyncio.get_running_loop().time() < deadline:
            if await _probe_up():
                came_back = True
                break
            await asyncio.sleep(5.0)

        if not came_back:
            await log_out("[reboot-verify] Host did not reconnect within timeout; skipping automatic re-scan.\n")
            return

        await log_out("[reboot-verify] Host is back online! Running post-reboot verification inventory scan...\n")
        if transport == "ssh":
            try:
                await self._run_via_ssh(session, run_id, host, res, "inventory", {}, log_out, log_err)
                await log_out(
                    f"[reboot-verify] Verified: pending_updates={host.pending_updates_count}, "
                    f"reboot_required={host.reboot_required}\n"
                )
            except Exception as exc:
                await log_err(f"[reboot-verify] Verification scan error: {exc}\n")
        else:
            # Trigger agent-side inventory via a lightweight sub-job
            await log_out("[reboot-verify] Agent reconnected and will push fresh inventory on check-in.\n")

    async def _run_via_agent(
        self,
        session: AsyncSession,
        run_id: str,
        result_id: str,
        host: Host,
        job_type: str,
        config: dict[str, Any],
        stdout_buf: list[str],
        stderr_buf: list[str],
        log_out,
    ) -> tuple[int, bool]:
        payload: dict[str, Any] = {
            "result_id": result_id,
            "run_id": run_id,
            "job_type": job_type,
            "os_family": host.os_family,
            "config": config,
        }
        if job_type == "os_update":
            if host.os_family == "windows":
                payload["script"] = build_windows_update_script(
                    run_id,
                    use_trampoline=False,  # Agent runs natively as LocalSystem!
                    uso_refresh=bool(config.get("uso_refresh", True)),
                    reboot_policy=str(config.get("reboot_policy", "never")),
                    exclude_kbs=list(config.get("exclude_kbs") or []),
                )
                payload["shell"] = "powershell"
            else:
                payload["script"] = build_linux_update_script(
                    security_only=bool(config.get("security_only", False)),
                    reboot_policy=str(config.get("reboot_policy", "never")),
                    use_sudo=False,
                )
                payload["shell"] = "sh"
        elif job_type == "reboot":
            payload["script"] = _build_reboot_script(host.os_family, use_sudo=False)
            payload["shell"] = "powershell" if host.os_family == "windows" else "sh"
        elif job_type == "docker_update":
            if host.os_family != "linux":
                await log_out(f"[lux] Skipping docker_update on non-Linux host '{host.hostname}'.\n")
                return 0, False
            payload["script"] = build_docker_update_script(
                stack_name=str(config.get("stack_name") or ""),
                skip_self_lux=bool(config.get("skip_self_lux", True)),
                ignore_buildable=bool(config.get("ignore_buildable", True)),
                remove_orphans=bool(config.get("remove_orphans", True)),
                prune_dangling_after=bool(config.get("prune_dangling_after", False)),
                use_sudo=False,
            )
            payload["shell"] = "sh"
        elif job_type == "system_cleanup":
            if host.os_family != "linux":
                await log_out(f"[lux] Skipping system_cleanup on non-Linux host '{host.hostname}'.\n")
                return 0, False
            payload["script"] = build_linux_cleanup_script(
                docker_prune=bool(config.get("docker_prune", True)),
                docker_prune_all=bool(config.get("docker_prune_all", False)),
                docker_prune_volumes=bool(config.get("docker_prune_volumes", False)),
                kernel_cleanup=bool(config.get("kernel_cleanup", True)),
                journal_vacuum=bool(config.get("journal_vacuum", True)),
                journal_max_size=str(config.get("journal_max_size") or "300M"),
                journal_max_age=str(config.get("journal_max_age") or "21d"),
                use_sudo=False,
            )
            payload["shell"] = "sh"
        elif job_type == "package":
            artifact_id = str(config.get("artifact_id") or "")
            art = await session.get(Artifact, artifact_id)
            if not art:
                raise ValueError("Selected artifact not found in vault.")
            remote_path = (
                f"C:\\Program Files\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                if host.os_family == "windows"
                else f"/var/lib/lux-agent/stage/{run_id[:8]}/{art.filename}"
            )
            payload["artifact"] = {
                "id": art.id,
                "filename": art.filename,
                "sha256": art.sha256,
                "remote_path": remote_path,
            }
            payload["script"] = build_package_install_command(
                os_family=host.os_family,
                remote_path=remote_path,
                kind=art.kind,
                install_args=str(config.get("install_args") or ""),
            )
            payload["shell"] = "powershell" if host.os_family == "windows" else "sh"
        elif job_type == "patch_chain":
            chain_id = str(config.get("chain_id") or "")
            chain = (
                await session.execute(
                    select(PatchChain)
                    .options(selectinload(PatchChain.steps).selectinload(PatchChainStep.artifact))
                    .where(PatchChain.id == chain_id)
                )
            ).scalar_one_or_none()
            if not chain:
                raise ValueError("Patch chain not found.")
            fact = (
                await session.execute(
                    select(HostFact).where(HostFact.host_id == host.id, HostFact.probe_slug == chain.probe_slug)
                )
            ).scalar_one_or_none()
            cur_ver = (fact.data or {}).get("release_level") if fact else None
            missing = compute_missing_chain_steps(chain.steps, cur_ver)
            if not missing:
                await log_out(f"[chain] Host already at {cur_ver}; zero missing steps in '{chain.name}'.\n")
                return 0, False
            steps_payload = []
            for step in missing:
                art = step.artifact
                remote_path = (
                    f"C:\\Program Files\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                    if host.os_family == "windows"
                    else f"/var/lib/lux-agent/stage/{run_id[:8]}/{art.filename}"
                )
                steps_payload.append(
                    {
                        "target_version": step.target_version,
                        "artifact": {
                            "id": art.id,
                            "filename": art.filename,
                            "sha256": art.sha256,
                            "remote_path": remote_path,
                        },
                        "script": build_package_install_command(
                            os_family=host.os_family,
                            remote_path=remote_path,
                            kind=art.kind,
                            install_args=step.install_args,
                        ),
                    }
                )
            payload["chain"] = {
                "name": chain.name,
                "shell": "powershell" if host.os_family == "windows" else "sh",
                "pre_script": (
                    build_qbd_pre_hook_ps1(
                        stop_services=bool((chain.pre_hooks or {}).get("stop_services", True)),
                        check_active_users=bool((chain.pre_hooks or {}).get("check_active_users", True)),
                    )
                    if host.os_family == "windows" and chain.probe_slug == "qbd"
                    else ""
                ),
                "post_script": (
                    build_qbd_post_hook_ps1()
                    if host.os_family == "windows" and chain.probe_slug == "qbd"
                    else ""
                ),
                "steps": steps_payload,
            }
        elif job_type == "self_update":
            payload["self_update"] = {
                "target_version": str(config.get("target_version") or ""),
            }
        elif job_type in ("script", "offboard"):
            payload["script"] = str(config.get("script") or "")
            payload["shell"] = "powershell" if host.os_family == "windows" else "sh"

        timeout_s = max(30, min(int(config.get("timeout", 1800)), 7200))
        payload["timeout_s"] = timeout_s
        job = PendingAgentJob(result_id=result_id, run_id=run_id, host_id=host.id, payload=payload)
        sent_now = await self._agent_gateway.dispatch_job(job)
        if not sent_now:
            await log_out("[agent] Host offline; job queued for next compiled agent check-in.\n")
        else:
            await log_out("[agent] Dispatched directly over live agent SSE stream.\n")

        agent_bucket = self._active_agent_results.setdefault(run_id, set())
        agent_key = (host.id, result_id)
        agent_bucket.add(agent_key)
        timed_out = False
        try:
            await asyncio.wait_for(job.done_event.wait(), timeout=timeout_s)
        except TimeoutError:
            timed_out = True
            await self._agent_gateway.cancel_job(
                host.id,
                result_id,
                reason=f"Timed out after {timeout_s}s waiting for agent response.",
            )
            stderr_buf.append(
                f"ERROR: Timed out waiting for compiled agent response after {timeout_s}s "
                "(agent may have disconnected or the remote command hung).\n"
            )
        finally:
            agent_bucket.discard(agent_key)
            # Logs were already streamed live to SSE via agent_api.py; persist into DB buffers only
            stdout_buf.extend(job.stdout_chunks)
            stderr_buf.extend(job.stderr_chunks)
            self._agent_gateway.clear_job(result_id)
        if timed_out:
            return 124, False
        return int(job.exit_code if job.exit_code is not None else 1), bool(job.rebooted)

    async def _run_via_ssh(
        self,
        session: AsyncSession,
        run_id: str,
        host: Host,
        res: HostRunResult,
        job_type: str,
        config: dict[str, Any],
        log_out,
        log_err,
    ) -> int:
        cred = await resolve_host_credential(session, self._vault, host)
        res.credential_used = cred.audit_label
        await session.commit()

        jump_host: str | None = None
        jump_cred = None
        jump_net: Network | None = None
        jump_host_key: str | None = None
        if host.network_id:
            net = await session.get(Network, host.network_id)
            if net and net.jump_host and net.jump_credential_id:
                j_row = await session.get(Credential, net.jump_credential_id)
                if j_row:
                    j_payload = self._vault.decrypt_json(j_row.encrypted_payload, aad=f"credentials:{j_row.id}")
                    from lux.transport.ssh_client import ResolvedCredential

                    jump_net = net
                    jump_host = net.jump_host
                    jump_host_key = net.jump_host_key
                    jump_cred = ResolvedCredential(
                        credential_id=j_row.id,
                        name=j_row.name,
                        tier="Jump Host",
                        kind=j_row.kind,
                        username=j_row.username or j_payload.get("username") or "root",
                        private_key=j_payload.get("private_key"),
                        passphrase=j_payload.get("passphrase"),
                        password=j_payload.get("password"),
                        key_fingerprint=j_row.key_fingerprint,
                    )

        async def _pin_if_needed(cmd_res) -> None:
            nonlocal jump_host_key
            changed = False
            if cmd_res.host_key_check and cmd_res.host_key_check.newly_pinned:
                host.ssh_host_key = cmd_res.host_key_check.pinned_key
                changed = True
                await log_out(f"[ssh] TOFU pinned host key {cmd_res.host_key_check.fingerprint}\n")
            if jump_net and cmd_res.jump_host_key_check and cmd_res.jump_host_key_check.newly_pinned:
                jump_net.jump_host_key = cmd_res.jump_host_key_check.pinned_key
                jump_host_key = jump_net.jump_host_key
                changed = True
                await log_out(f"[ssh] TOFU pinned jump-host key {cmd_res.jump_host_key_check.fingerprint}\n")
            if changed:
                await session.commit()

        if job_type == "inventory":
            cmd = (
                encode_powershell_command(WINDOWS_INVENTORY_PS1)
                if host.os_family == "windows"
                else LINUX_INVENTORY_SH
            )
            cmd_res = await self._ssh.run_command(
                host, cred, cmd, timeout=120, jump_host=jump_host, jump_cred=jump_cred, jump_host_key=jump_host_key
            )
            await _pin_if_needed(cmd_res)
            if cmd_res.exit_code != 0:
                await log_err(cmd_res.stderr or "Inventory collector failed.\n")
                return cmd_res.exit_code
            parsed = parse_collector_json(cmd_res.stdout)
            await ingest_host_inventory(session, host, parsed)
            await self._run_custom_probes_ssh(
                session, host, cred, jump_host, jump_cred, log_out, jump_host_key=jump_host_key
            )
            await log_out(
                f"[inventory] OK: {host.os_version_summary} | pending={host.pending_updates_count} "
                f"| reboot_required={host.reboot_required}\n"
            )
            return 0

        if job_type == "os_update":
            if host.os_family == "windows":
                script = build_windows_update_script(
                    run_id,
                    use_trampoline=True,
                    uso_refresh=bool(config.get("uso_refresh", True)),
                    reboot_policy=str(config.get("reboot_policy", "never")),
                    exclude_kbs=list(config.get("exclude_kbs") or []),
                )
                cmd = encode_powershell_command(script)
            else:
                cmd = build_linux_update_script(
                    security_only=bool(config.get("security_only", False)),
                    reboot_policy=str(config.get("reboot_policy", "never")),
                    use_sudo=True,
                )
            cmd_res = await self._ssh.run_command(
                host,
                cred,
                cmd,
                timeout=int(config.get("timeout", 2700)),
                on_stdout=log_out,
                on_stderr=log_err,
                jump_host=jump_host,
                jump_cred=jump_cred,
                jump_host_key=jump_host_key,
            )
            await _pin_if_needed(cmd_res)
            return cmd_res.exit_code

        if job_type == "reboot":
            reboot_script = _build_reboot_script(host.os_family, use_sudo=True)
            cmd = encode_powershell_command(reboot_script) if host.os_family == "windows" else reboot_script
            cmd_res = await self._ssh.run_command(
                host,
                cred,
                cmd,
                timeout=60,
                on_stdout=log_out,
                on_stderr=log_err,
                jump_host=jump_host,
                jump_cred=jump_cred,
                jump_host_key=jump_host_key,
            )
            await _pin_if_needed(cmd_res)
            return cmd_res.exit_code

        if job_type == "docker_update":
            if host.os_family != "linux":
                await log_out(f"[lux] Skipping docker_update on non-Linux host '{host.hostname}'.\n")
                return 0
            cmd = build_docker_update_script(
                stack_name=str(config.get("stack_name") or ""),
                skip_self_lux=bool(config.get("skip_self_lux", True)),
                ignore_buildable=bool(config.get("ignore_buildable", True)),
                remove_orphans=bool(config.get("remove_orphans", True)),
                prune_dangling_after=bool(config.get("prune_dangling_after", False)),
                use_sudo=True,
            )
            cmd_res = await self._ssh.run_command(
                host,
                cred,
                cmd,
                timeout=int(config.get("timeout", 1800)),
                on_stdout=log_out,
                on_stderr=log_err,
                jump_host=jump_host,
                jump_cred=jump_cred,
                jump_host_key=jump_host_key,
            )
            await _pin_if_needed(cmd_res)
            if cmd_res.exit_code == 0 and bool(config.get("rescan_after", True)):
                await log_out("\n[lux] Refreshing host inventory after Docker stack update...\n")
                try:
                    await self._run_via_ssh(session, run_id, host, res, "inventory", {}, log_out, log_err)
                except Exception as exc:
                    await log_err(f"[lux] Post-update inventory refresh warning: {exc}\n")
            return cmd_res.exit_code

        if job_type == "system_cleanup":
            if host.os_family != "linux":
                await log_out(f"[lux] Skipping system_cleanup on non-Linux host '{host.hostname}'.\n")
                return 0
            cmd = build_linux_cleanup_script(
                docker_prune=bool(config.get("docker_prune", True)),
                docker_prune_all=bool(config.get("docker_prune_all", False)),
                docker_prune_volumes=bool(config.get("docker_prune_volumes", False)),
                kernel_cleanup=bool(config.get("kernel_cleanup", True)),
                journal_vacuum=bool(config.get("journal_vacuum", True)),
                journal_max_size=str(config.get("journal_max_size") or "300M"),
                journal_max_age=str(config.get("journal_max_age") or "21d"),
                use_sudo=True,
            )
            cmd_res = await self._ssh.run_command(
                host,
                cred,
                cmd,
                timeout=int(config.get("timeout", 1800)),
                on_stdout=log_out,
                on_stderr=log_err,
                jump_host=jump_host,
                jump_cred=jump_cred,
                jump_host_key=jump_host_key,
            )
            await _pin_if_needed(cmd_res)
            if cmd_res.exit_code == 0 and bool(config.get("rescan_after", True)):
                await log_out("\n[lux] Refreshing host inventory to record reclaimed disk space...\n")
                try:
                    await self._run_via_ssh(session, run_id, host, res, "inventory", {}, log_out, log_err)
                except Exception as exc:
                    await log_err(f"[lux] Post-cleanup inventory refresh warning: {exc}\n")
            return cmd_res.exit_code

        if job_type == "package":
            artifact_id = str(config.get("artifact_id") or "")
            art = await session.get(Artifact, artifact_id)
            if not art:
                raise ValueError("Selected artifact not found in vault.")
            local_file = self._settings.vault_dir / art.rel_path
            remote_path = (
                f"C:\\Program Files\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                if host.os_family == "windows"
                else f"/var/lib/lux-agent/stage/{run_id[:8]}/{art.filename}"
            )
            await log_out(f"[stage] Uploading {art.filename} ({art.size_bytes} bytes) via SFTP + SHA-256 verify...\n")
            await self._ssh.upload_and_verify(
                host, cred, local_file, remote_path, art.sha256, jump_host=jump_host, jump_cred=jump_cred, jump_host_key=jump_host_key
            )
            install_script = build_package_install_command(
                os_family=host.os_family,
                remote_path=remote_path,
                kind=art.kind,
                install_args=str(config.get("install_args") or ""),
            )
            cmd = encode_powershell_command(install_script) if host.os_family == "windows" else install_script
            cmd_res = await self._ssh.run_command(
                host,
                cred,
                cmd,
                timeout=int(config.get("timeout", 900)),
                on_stdout=log_out,
                on_stderr=log_err,
                jump_host=jump_host,
                jump_cred=jump_cred,
                jump_host_key=jump_host_key,
            )
            await _pin_if_needed(cmd_res)
            return cmd_res.exit_code

        if job_type == "patch_chain":
            chain_id = str(config.get("chain_id") or "")
            chain = (
                await session.execute(
                    select(PatchChain)
                    .options(selectinload(PatchChain.steps).selectinload(PatchChainStep.artifact))
                    .where(PatchChain.id == chain_id)
                )
            ).scalar_one_or_none()
            if not chain:
                raise ValueError("Patch chain not found.")

            # Determine current version from host fact probe
            fact = (
                await session.execute(
                    select(HostFact).where(HostFact.host_id == host.id, HostFact.probe_slug == chain.probe_slug)
                )
            ).scalar_one_or_none()
            cur_ver = (fact.data or {}).get("release_level") if fact else None
            missing = compute_missing_chain_steps(chain.steps, cur_ver)
            if not missing:
                await log_out(f"[chain] Host already at {cur_ver}; zero missing steps in '{chain.name}'.\n")
                return 0

            await log_out(
                f"[chain] Current={cur_ver or 'unknown'}; applying {len(missing)} step(s): "
                f"{' -> '.join(s.target_version for s in missing)}\n"
            )
            if host.os_family == "windows" and chain.probe_slug == "qbd":
                pre_ps = build_qbd_pre_hook_ps1(
                    stop_services=bool((chain.pre_hooks or {}).get("stop_services", True)),
                    check_active_users=bool((chain.pre_hooks or {}).get("check_active_users", True)),
                )
                pre_res = await self._ssh.run_command(
                    host,
                    cred,
                    encode_powershell_command(pre_ps),
                    on_stdout=log_out,
                    on_stderr=log_err,
                    jump_host=jump_host,
                    jump_cred=jump_cred,
                )
                await _pin_if_needed(pre_res)
                if pre_res.exit_code != 0:
                    return pre_res.exit_code

            try:
                for step in missing:
                    art = step.artifact
                    local_file = self._settings.vault_dir / art.rel_path
                    remote_path = (
                        f"C:\\ProgramData\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                        if host.os_family == "windows"
                        else f"/var/tmp/lux-stage/{run_id[:8]}/{art.filename}"
                    )
                    await log_out(f"[chain] Step {step.target_version}: staging {art.filename}...\n")
                    up_check = await self._ssh.upload_and_verify(
                        host,
                        cred,
                        local_file,
                        remote_path,
                        art.sha256,
                        jump_host=jump_host,
                        jump_cred=jump_cred,
                    )
                    if up_check and up_check.newly_pinned:
                        host.ssh_host_key = up_check.pinned_key
                        await session.commit()
                    install_cmd = build_package_install_command(
                        os_family=host.os_family,
                        remote_path=remote_path,
                        kind=art.kind,
                        install_args=step.install_args,
                    )
                    wire_cmd = encode_powershell_command(install_cmd) if host.os_family == "windows" else install_cmd
                    step_res = await self._ssh.run_command(
                        host,
                        cred,
                        wire_cmd,
                        timeout=900,
                        on_stdout=log_out,
                        on_stderr=log_err,
                        jump_host=jump_host,
                        jump_cred=jump_cred,
                    )
                    await _pin_if_needed(step_res)
                    if step_res.exit_code != 0:
                        await log_err(f"[chain] Aborted at step {step.target_version} (exit={step_res.exit_code})\n")
                        return step_res.exit_code
            finally:
                if host.os_family == "windows" and chain.probe_slug == "qbd":
                    try:
                        await self._ssh.run_command(
                            host,
                            cred,
                            encode_powershell_command(build_qbd_post_hook_ps1()),
                            on_stdout=log_out,
                            jump_host=jump_host,
                            jump_cred=jump_cred,
                        )
                    except Exception as post_exc:
                        await log_err(f"[chain] Warning: post-hook failed: {post_exc}\n")
            return 0

        # Default: ad-hoc or saved script
        raw_script = str(config.get("script") or "")
        if not raw_script.strip():
            raise ValueError("Script body is empty.")
        cmd = encode_powershell_command(raw_script) if host.os_family == "windows" else raw_script
        cmd_res = await self._ssh.run_command(
            host,
            cred,
            cmd,
            timeout=int(config.get("timeout", 600)),
            on_stdout=log_out,
            on_stderr=log_err,
            jump_host=jump_host,
            jump_cred=jump_cred,
        )
        await _pin_if_needed(cmd_res)
        return cmd_res.exit_code

    async def _run_custom_probes_ssh(
        self,
        session: AsyncSession,
        host: Host,
        cred,
        jump_host: str | None,
        jump_cred,
        log_out,
        *,
        jump_host_key: str | None = None,
    ) -> None:
        """Execute user-defined CustomProbe scripts matching the host's OS family and upsert HostFacts."""
        host_id = host.id
        host_os = host.os_family
        probes = (
            await session.execute(
                select(CustomProbe).where(
                    CustomProbe.is_enabled.is_(True),
                    CustomProbe.os_family.in_(("any", host_os)),
                )
            )
        ).scalars().all()
        probe_specs = [(p.slug, p.name, p.script) for p in probes if p.script.strip()]
        now = datetime.now(UTC)
        for p_slug, p_name, p_script in probe_specs:
            try:
                cmd = encode_powershell_command(p_script) if host_os == "windows" else p_script
                res = await self._ssh.run_command(
                    host,
                    cred,
                    cmd,
                    timeout=45,
                    jump_host=jump_host,
                    jump_cred=jump_cred,
                    jump_host_key=jump_host_key,
                )
                badge = f"{p_name}: exit {res.exit_code}"
                status = "ok" if res.exit_code == 0 else "error"
                data: dict[str, Any] = {"exit_code": res.exit_code, "raw": res.stdout.strip()[:2000]}
                try:
                    parsed = parse_collector_json(res.stdout)
                    if isinstance(parsed, dict):
                        badge = str(parsed.get("summary_badge") or parsed.get("badge") or p_name)[:128]
                        status = str(parsed.get("status") or ("ok" if res.exit_code == 0 else "warning"))[:32]
                        data = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
                except Exception:
                    first_line = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
                    if first_line and res.exit_code == 0:
                        badge = first_line[:128]

                async with self._session_factory() as p_session:
                    existing = (
                        await p_session.execute(
                            select(HostFact).where(HostFact.host_id == host_id, HostFact.probe_slug == p_slug)
                        )
                    ).scalar_one_or_none()
                    if existing:
                        existing.summary_badge = badge
                        existing.status = status
                        existing.data = data
                        existing.updated_at = now
                    else:
                        p_session.add(
                            HostFact(
                                host_id=host_id,
                                probe_slug=p_slug,
                                summary_badge=badge,
                                status=status,
                                data=data,
                                updated_at=now,
                            )
                        )
                    await p_session.commit()
                await log_out(f"[probe:{p_slug}] {badge} ({status})\n")
            except Exception as exc:
                await log_out(f"[probe:{p_slug}] warning: {exc}\n")

    async def _finalize_run(self, run_id: str) -> None:
        was_cancelled = run_id in self._cancelled_runs
        self._cancelled_runs.discard(run_id)
        self._canary_cancelled.discard(run_id)
        self._canary_gates.pop(run_id, None)
        self._active_host_tasks.pop(run_id, None)
        self._active_agent_results.pop(run_id, None)

        async with self._session_factory() as session:
            run = (
                await session.execute(
                    select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
                )
            ).scalar_one_or_none()
            if not run:
                return
            ok = sum(1 for r in run.results if r.status == "succeeded")
            failed = sum(1 for r in run.results if r.status == "failed")
            skipped = sum(1 for r in run.results if r.status == "skipped")
            cancelled = sum(1 for r in run.results if r.status == "cancelled")
            pending_appr = sum(1 for r in run.results if r.status == "pending_approval")
            total = len(run.results)
            if was_cancelled or cancelled > 0 or (total > 0 and skipped == total):
                run.status = "cancelled"
            elif pending_appr > 0 and failed == 0 and ok + pending_appr == total:
                run.status = "pending_approval"
            elif total > 0 and ok == total:
                run.status = "succeeded"
            elif ok == 0 and (failed > 0 or skipped < total):
                run.status = "failed"
            else:
                run.status = "partial"
            run.summary = {
                "total": total,
                "succeeded": ok,
                "failed": failed,
                "skipped": skipped,
                "cancelled": cancelled,
                "pending_approval": pending_appr,
            }
            run.finished_at = datetime.now(UTC)
            await session.commit()

            branding = await load_branding(session, self._settings)
            event_name = "job_failed" if failed > 0 else "job_completed"
            await notify_event(
                session,
                self._vault,
                branding,
                event=event_name,
                title=f"Job '{run.job_name}' {run.status} ({ok}/{total} OK)",
                body=(
                    f"Run ID: {run.id}\nType: {run.job_type}\n"
                    f"Succeeded: {ok} | Failed: {failed} | Skipped: {skipped}"
                    + (f" | Cancelled: {cancelled}" if cancelled else "")
                    + (f" | Pending Approval: {pending_appr}" if pending_appr else "")
                ),
            )
        await self.publish_event(run_id, {"type": "run_finished", "status": run.status})
