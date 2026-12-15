"""Server-side gateway for compiled lux-agent push check-ins and real-time SSE pull dispatch."""

from __future__ import annotations

import asyncio
import json
import shlex
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

from lux.branding.service import BrandingConfig


@dataclass
class PendingAgentJob:
    result_id: str
    run_id: str
    host_id: str
    payload: dict[str, Any]
    done_event: asyncio.Event = field(default_factory=asyncio.Event)
    exit_code: int | None = None
    rebooted: bool = False
    stdout_chunks: list[str] = field(default_factory=list)
    stderr_chunks: list[str] = field(default_factory=list)


class AgentGateway:
    """Tracks live SSE streams from compiled lux-agent clients and queues offline jobs."""

    def __init__(self) -> None:
        self._streams: dict[str, asyncio.Queue[dict[str, Any]]] = {}
        self._offline_queues: dict[str, list[dict[str, Any]]] = {}
        self._active_jobs: dict[str, PendingAgentJob] = {}

    def is_connected(self, host_id: str) -> bool:
        return host_id in self._streams

    def connected_host_ids(self) -> set[str]:
        return set(self._streams.keys())

    async def disconnect(self, host_id: str) -> None:
        """Close any active SSE stream for this host and drop queued offline jobs."""
        self._offline_queues.pop(host_id, None)
        queue = self._streams.pop(host_id, None)
        if queue is not None:
            await queue.put({"_disconnect": True})

    async def stream_events(self, host_id: str) -> AsyncIterator[str]:
        """Async SSE stream held open by a connected compiled lux-agent."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._streams[host_id] = queue

        # Flush any jobs queued while agent was offline
        queued = self._offline_queues.pop(host_id, [])
        for msg in queued:
            await queue.put(msg)

        try:
            yield f"event: connected\ndata: {json.dumps({'host_id': host_id})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=25.0)
                    if msg.get("_disconnect"):
                        break
                    event_name = msg.get("event", "job")
                    yield f"event: {event_name}\ndata: {json.dumps(msg)}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            if self._streams.get(host_id) is queue:
                self._streams.pop(host_id, None)

    async def dispatch_job(self, job: PendingAgentJob) -> bool:
        """Dispatch a job immediately if the agent SSE stream is connected, else queue offline."""
        self._active_jobs[job.result_id] = job
        message = {"event": "job", "result_id": job.result_id, **job.payload}
        queue = self._streams.get(job.host_id)
        if queue is not None:
            await queue.put(message)
            return True
        self._offline_queues.setdefault(job.host_id, []).append(message)
        return False

    def pop_next_offline_job(self, host_id: str) -> dict[str, Any] | None:
        """Fallback HTTP polling endpoint for proxies that block SSE streams."""
        items = self._offline_queues.get(host_id)
        if not items:
            return None
        msg = items.pop(0)
        if not items:
            self._offline_queues.pop(host_id, None)
        return msg

    def append_log(self, result_id: str, stream: str, chunk: str) -> None:
        job = self._active_jobs.get(result_id)
        if not job:
            return
        if stream == "stderr":
            job.stderr_chunks.append(chunk)
        else:
            job.stdout_chunks.append(chunk)

    def complete_job(self, result_id: str, exit_code: int, *, rebooted: bool = False) -> None:
        job = self._active_jobs.get(result_id)
        if not job:
            return
        job.exit_code = exit_code
        job.rebooted = rebooted
        job.done_event.set()

    def get_active_job(self, result_id: str) -> PendingAgentJob | None:
        return self._active_jobs.get(result_id)

    def is_artifact_authorized_for_host(self, host_id: str, artifact_id: str) -> bool:
        """Return True only if artifact_id is referenced by an active or queued job for host_id."""
        if not host_id or not artifact_id:
            return False

        def _payload_has_artifact(payload: dict[str, Any]) -> bool:
            art = payload.get("artifact")
            if isinstance(art, dict) and str(art.get("id") or "") == artifact_id:
                return True
            chain = payload.get("chain")
            if isinstance(chain, dict):
                for step in chain.get("steps") or []:
                    if isinstance(step, dict):
                        s_art = step.get("artifact")
                        if isinstance(s_art, dict) and str(s_art.get("id") or "") == artifact_id:
                            return True
            return False

        for job in self._active_jobs.values():
            if job.host_id == host_id and _payload_has_artifact(job.payload):
                return True
        for msg in self._offline_queues.get(host_id) or []:
            if _payload_has_artifact(msg):
                return True
        return False

    async def cancel_job(self, host_id: str, result_id: str, *, reason: str = "Cancelled by operator.") -> bool:
        """Send an SSE cancel event to a connected agent, drop offline queue entry, and unblock waiter."""
        cancelled = False
        queued = self._offline_queues.get(host_id)
        if queued:
            before = len(queued)
            remaining = [m for m in queued if m.get("result_id") != result_id]
            if len(remaining) != before:
                cancelled = True
                if remaining:
                    self._offline_queues[host_id] = remaining
                else:
                    self._offline_queues.pop(host_id, None)
        queue = self._streams.get(host_id)
        if queue is not None:
            await queue.put({"event": "cancel", "result_id": result_id, "reason": reason})
            cancelled = True
        job = self._active_jobs.get(result_id)
        if job is not None and not job.done_event.is_set():
            job.stderr_chunks.append(f"[lux] {reason}\n")
            job.exit_code = 130
            job.done_event.set()
            cancelled = True
        return cancelled

    def clear_job(self, result_id: str) -> None:
        job = self._active_jobs.pop(result_id, None)
        if job:
            queued = self._offline_queues.get(job.host_id)
            if queued:
                self._offline_queues[job.host_id] = [m for m in queued if m.get("result_id") != result_id]
                if not self._offline_queues[job.host_id]:
                    self._offline_queues.pop(job.host_id, None)


def _ps_lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def build_agent_install_windows(
    public_url: str,
    enrollment_token: str,
    branding: BrandingConfig,
) -> str:
    """Generate a 1-liner PowerShell installer downloading the compiled Go agent from this Lux server."""
    base = public_url.rstrip("/")
    svc = branding.agent_service_name
    disp = branding.agent_display_name
    dl_url = f"{base}/downloads/lux-agent-windows-amd64.exe"
    return (
        "$ErrorActionPreference='Stop'; "
        f"$dir=Join-Path 'C:\\Program Files' {_ps_lit(svc)}; New-Item -ItemType Directory -Force -Path $dir | Out-Null; "
        f"$bin=Join-Path $dir {_ps_lit(svc + '.exe')}; "
        f"Invoke-WebRequest -Uri {_ps_lit(dl_url)} -OutFile $bin; "
        f"& $bin enroll --server {_ps_lit(base)} --token {_ps_lit(enrollment_token)} --service-name {_ps_lit(svc)} --display-name {_ps_lit(disp)}; "
        f"& $bin install --service-name {_ps_lit(svc)} --display-name {_ps_lit(disp)}; "
        f"Write-Host {_ps_lit(disp + ' enrolled and running.')} -ForegroundColor Green"
    )


def build_agent_install_linux(
    public_url: str,
    enrollment_token: str,
    branding: BrandingConfig,
    *,
    use_sudo: bool = True,
) -> str:
    """Generate a 1-liner Bash installer downloading the compiled Go agent from this Lux server."""
    base = shlex.quote(public_url.rstrip("/"))
    base_prefix = shlex.quote(public_url.rstrip("/") + "/downloads/lux-agent-linux-")
    tok = shlex.quote(enrollment_token)
    svc = shlex.quote(branding.agent_service_name)
    disp = shlex.quote(branding.agent_display_name)
    su = "sudo " if use_sudo else ""
    return (
        "ARCH=$(uname -m); "
        "case $ARCH in x86_64) GOARCH=amd64;; aarch64|arm64) GOARCH=arm64;; *) echo 'Unsupported arch'; exit 1;; esac; "
        f"{su}curl -fsSL {base_prefix}\"$GOARCH\" -o /usr/local/bin/{svc} && "
        f"{su}chmod +x /usr/local/bin/{svc} && "
        f"{su}/usr/local/bin/{svc} enroll --server {base} --token {tok} --service-name {svc} --display-name {disp} && "
        f"{su}/usr/local/bin/{svc} install --service-name {svc} --display-name {disp}"
    )
