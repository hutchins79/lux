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
from lux.transport.federation import trigger_remote_job
from lux.transport.proxmox import ProxmoxClient
from lux.transport.ssh_client import (
    SSHSessionManager,
    encode_powershell_command,
    resolve_host_credential,
)

log = logging.getLogger("lux.orchestrator")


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
        self._canary_cancelled.add(run_id)
        gate = self._canary_gates.get(run_id)
        if gate:
            gate.set()
            return True
        return False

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
                for res_id, host_id in result_map:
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
            async with sem:
                await self._run_single_host(
                    run_id, res_id, host_id, job_type, config, snapshot_before_run, snapshot_retention
                )

        await asyncio.gather(*(_worker(r, h) for r, h in items))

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
        async with self._lock_for_host(host_id):
            async with self._session_factory() as session:
                host = await session.get(Host, host_id)
                res = await session.get(HostRunResult, result_id)
                if not host or not res:
                    return False

                res.status = "running"
                res.started_at = datetime.now(UTC)
                await session.commit()
                await self.publish_event(
                    run_id,
                    {"type": "host_started", "result_id": result_id, "hostname": host.hostname},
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
                    if transport == "federation":
                        exit_code = await self._run_via_federation(session, host, job_type, config, _append_out)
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
                    res.exit_code = exit_code
                    res.rebooted = agent_rebooted or ("lux_reboot_required=true" in full_out.lower())
                    res.status = "succeeded" if exit_code == 0 else "failed"
                    res.finished_at = datetime.now(UTC)
                    await session.commit()
                    await self.publish_event(
                        run_id,
                        {
                            "type": "host_finished",
                            "result_id": result_id,
                            "hostname": host.hostname,
                            "status": res.status,
                            "exit_code": exit_code,
                        },
                    )
                    return exit_code == 0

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
                        title=f"SSH Host Key Mismatch: {host.hostname}",
                        body=str(exc),
                    )
                    await self.publish_event(
                        run_id,
                        {"type": "host_finished", "result_id": result_id, "hostname": host.hostname, "status": "failed"},
                    )
                    return False
                except Exception as exc:
                    await session.rollback()
                    res = await session.get(HostRunResult, result_id)
                    if res:
                        res.status = "failed"
                        res.exit_code = 1
                        res.stdout_log = "".join(stdout_buf)
                        res.stderr_log = "".join(stderr_buf) + f"\nERROR: {exc}\n"
                        res.finished_at = datetime.now(UTC)
                        await session.commit()
                    await self.publish_event(
                        run_id,
                        {
                            "type": "host_finished",
                            "result_id": result_id,
                            "hostname": host.hostname,
                            "status": "failed",
                            "error": str(exc),
                        },
                    )
                    return False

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
    ) -> int:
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
        await log_out(f"[federation] Remote run started: {resp.get('run_id', 'ok')}\n")
        return 0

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
        elif job_type == "package":
            artifact_id = str(config.get("artifact_id") or "")
            art = await session.get(Artifact, artifact_id)
            if not art:
                raise ValueError("Selected artifact not found in vault.")
            remote_path = (
                f"C:\\ProgramData\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                if host.os_family == "windows"
                else f"/var/tmp/lux-stage/{run_id[:8]}/{art.filename}"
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
        elif job_type == "script":
            payload["script"] = str(config.get("script") or "")
            payload["shell"] = "powershell" if host.os_family == "windows" else "sh"

        job = PendingAgentJob(result_id=result_id, run_id=run_id, host_id=host.id, payload=payload)
        sent_now = await self._agent_gateway.dispatch_job(job)
        if not sent_now:
            await log_out("[agent] Host offline; job queued for next compiled agent check-in.\n")
        else:
            await log_out("[agent] Dispatched directly over live agent SSE stream.\n")

        timeout_s = int(config.get("timeout", 1800))
        try:
            await asyncio.wait_for(job.done_event.wait(), timeout=timeout_s)
        finally:
            # Logs were already streamed live to SSE via agent_api.py; persist into DB buffers only
            stdout_buf.extend(job.stdout_chunks)
            stderr_buf.extend(job.stderr_chunks)
            self._agent_gateway.clear_job(result_id)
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
        if host.network_id:
            net = await session.get(Network, host.network_id)
            if net and net.jump_host and net.jump_credential_id:
                j_row = await session.get(Credential, net.jump_credential_id)
                if j_row:
                    j_payload = self._vault.decrypt_json(j_row.encrypted_payload, aad=f"credentials:{j_row.id}")
                    from lux.transport.ssh_client import ResolvedCredential

                    jump_host = net.jump_host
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
            if cmd_res.host_key_check and cmd_res.host_key_check.newly_pinned:
                host.ssh_host_key = cmd_res.host_key_check.pinned_key
                await session.commit()
                await log_out(f"[ssh] TOFU pinned host key {cmd_res.host_key_check.fingerprint}\n")

        if job_type == "inventory":
            cmd = (
                encode_powershell_command(WINDOWS_INVENTORY_PS1)
                if host.os_family == "windows"
                else LINUX_INVENTORY_SH
            )
            cmd_res = await self._ssh.run_command(
                host, cred, cmd, timeout=120, jump_host=jump_host, jump_cred=jump_cred
            )
            await _pin_if_needed(cmd_res)
            if cmd_res.exit_code != 0:
                await log_err(cmd_res.stderr or "Inventory collector failed.\n")
                return cmd_res.exit_code
            parsed = parse_collector_json(cmd_res.stdout)
            await ingest_host_inventory(session, host, parsed)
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
            )
            await _pin_if_needed(cmd_res)
            return cmd_res.exit_code

        if job_type == "package":
            artifact_id = str(config.get("artifact_id") or "")
            art = await session.get(Artifact, artifact_id)
            if not art:
                raise ValueError("Selected artifact not found in vault.")
            local_file = self._settings.vault_dir / art.rel_path
            remote_path = (
                f"C:\\ProgramData\\Lux\\stage\\{run_id[:8]}\\{art.filename}"
                if host.os_family == "windows"
                else f"/var/tmp/lux-stage/{run_id[:8]}/{art.filename}"
            )
            await log_out(f"[stage] Uploading {art.filename} ({art.size_bytes} bytes) via SFTP + SHA-256 verify...\n")
            await self._ssh.upload_and_verify(
                host, cred, local_file, remote_path, art.sha256, jump_host=jump_host, jump_cred=jump_cred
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

    async def _finalize_run(self, run_id: str) -> None:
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
            total = len(run.results)
            if total > 0 and ok == total:
                run.status = "succeeded"
            elif ok == 0 and (failed > 0 or skipped < total):
                run.status = "failed"
            else:
                run.status = "partial"
            run.summary = {"total": total, "succeeded": ok, "failed": failed, "skipped": skipped}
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
                ),
            )
        await self.publish_event(run_id, {"type": "run_finished", "status": run.status})
