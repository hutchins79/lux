"""Universal FastMCP (/mcp) AI Agent Portal usable by any MCP-compatible AI agent."""

from __future__ import annotations

from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from fastmcp import FastMCP
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.db.models import ApiToken, Host, InstalledSoftware, JobRun, JobTemplate, PendingApproval
from lux.notifications.dispatcher import notify_event
from lux.security.auth import hash_token
from lux.web.deps import AppRuntime, build_approval_payload, record_audit

_CURRENT_TOKEN_RAW: ContextVar[str | None] = ContextVar("lux_mcp_token_raw", default=None)


class MCPBearerAuthMiddleware:
    """ASGI middleware enforcing valid Bearer token authentication on /mcp before session init."""

    def __init__(self, app, rt: AppRuntime) -> None:
        self.app = app
        self._rt = rt

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            headers = dict(scope.get("headers") or [])
            auth_val = headers.get(b"authorization", b"").decode("latin-1")
            raw = auth_val.removeprefix("Bearer ").strip() if auth_val.startswith("Bearer ") else None
            if not raw:
                await self._send_401(send, "Authorization: Bearer <token> header required.")
                return
            th = hash_token(raw)
            async with self._rt.session_factory() as session:
                tok = (
                    await session.execute(
                        select(ApiToken).where(ApiToken.token_hash == th, ApiToken.is_active.is_(True))
                    )
                ).scalar_one_or_none()
            if not tok:
                await self._send_401(send, "Invalid or revoked AI Agent API token.")
                return
            tok_reset = _CURRENT_TOKEN_RAW.set(raw)
            try:
                await self.app(scope, receive, send)
            finally:
                _CURRENT_TOKEN_RAW.reset(tok_reset)
        else:
            await self.app(scope, receive, send)

    @staticmethod
    async def _send_401(send, message: str) -> None:
        body = f'{{"error":"{message}"}}'.encode()
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


async def _resolve_agent_token(rt: AppRuntime, required_scope: str) -> ApiToken:
    raw = _CURRENT_TOKEN_RAW.get()
    if not raw:
        raise PermissionError("Authorization: Bearer <token> header is required for MCP access.")
    th = hash_token(raw)
    async with rt.session_factory() as session:
        tok = (
            await session.execute(select(ApiToken).where(ApiToken.token_hash == th, ApiToken.is_active.is_(True)))
        ).scalar_one_or_none()
        if not tok:
            raise PermissionError("Invalid or revoked AI Agent API token.")
        if required_scope not in (tok.scopes or []):
            raise PermissionError(f"Agent token '{tok.name}' lacks required scope '{required_scope}'.")
        tok.last_used_at = datetime.now(UTC)
        await session.commit()
        return tok


def build_mcp_server(rt: AppRuntime) -> FastMCP:
    """Create the FastMCP server exposing universal fleet read & approval-gated action tools."""
    mcp = FastMCP(
        name=rt.settings.brand_name,
        instructions=(
            "Universal Fleet Operations AI Agent Portal. Inspect Windows & Linux fleet inventory, "
            "pending OS updates, custom facts (e.g. QuickBooks Desktop R-levels), installed software, "
            "and federated sites. Mutating actions respect token scopes and human approval gates."
        ),
    )

    @mcp.tool()
    async def fleet_summary() -> dict[str, Any]:
        """Return overall fleet counts, OS breakdown, pending updates, and federated instance status."""
        await _resolve_agent_token(rt, "fleet:read")
        async with rt.session_factory() as session:
            hosts = (await session.execute(select(Host).where(Host.status != "ignored"))).scalars().all()
            return {
                "total_hosts": len(hosts),
                "windows": sum(1 for h in hosts if h.os_family == "windows"),
                "linux": sum(1 for h in hosts if h.os_family == "linux"),
                "hosts_with_pending_updates": sum(1 for h in hosts if h.pending_updates_count > 0),
                "total_pending_updates": sum(h.pending_updates_count for h in hosts),
                "reboot_required": sum(1 for h in hosts if h.reboot_required),
                "agents_online": sum(1 for h in hosts if h.agent_online),
            }

    @mcp.tool()
    async def fleet_list_hosts(
        os_family: str = "",
        tag: str = "",
        pending_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List managed hosts across all local and federated instances."""
        await _resolve_agent_token(rt, "fleet:read")
        async with rt.session_factory() as session:
            q = select(Host).options(selectinload(Host.facts), selectinload(Host.remote_instance)).where(
                Host.status != "ignored"
            )
            if os_family in ("windows", "linux"):
                q = q.where(Host.os_family == os_family)
            if pending_only:
                q = q.where(Host.pending_updates_count > 0)
            hosts = (await session.execute(q.order_by(Host.hostname))).scalars().all()
            if tag:
                hosts = [h for h in hosts if tag in (h.tags or [])]
            return [
                {
                    "id": h.id,
                    "hostname": h.hostname,
                    "address": h.address,
                    "instance": h.remote_instance.name if h.remote_instance else "Local",
                    "transport": h.transport_mode,
                    "os_family": h.os_family,
                    "os_version": h.os_version_summary,
                    "pending_updates": h.pending_updates_count,
                    "reboot_required": h.reboot_required,
                    "facts": {f.probe_slug: f.summary_badge for f in h.facts},
                    "tags": h.tags or [],
                }
                for h in hosts
            ]

    @mcp.tool()
    async def fleet_search_software(query: str) -> list[dict[str, str]]:
        """Search installed software across every local and federated Windows & Linux host."""
        await _resolve_agent_token(rt, "fleet:read")
        async with rt.session_factory() as session:
            rows = (
                await session.execute(
                    select(InstalledSoftware, Host.hostname)
                    .join(Host, Host.id == InstalledSoftware.host_id)
                    .where(InstalledSoftware.name.ilike(f"%{query}%"))
                    .limit(100)
                )
            ).all()
            return [
                {"hostname": hn, "name": sw.name, "version": sw.version, "publisher": sw.publisher}
                for sw, hn in rows
            ]

    @mcp.tool()
    async def fleet_list_runs(limit: int = 15) -> list[dict[str, Any]]:
        """List recent fleet job runs and their per-host outcome summaries."""
        await _resolve_agent_token(rt, "fleet:read")
        async with rt.session_factory() as session:
            clamped = max(1, min(int(limit), 50))
            runs = (
                await session.execute(select(JobRun).order_by(JobRun.started_at.desc()).limit(clamped))
            ).scalars().all()
            return [
                {
                    "id": r.id,
                    "job_name": r.job_name,
                    "job_type": r.job_type,
                    "status": r.status,
                    "summary": r.summary,
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                }
                for r in runs
            ]

    @mcp.tool()
    async def fleet_trigger_inventory(host_ids: list[str]) -> dict[str, Any]:
        """Trigger an immediate inventory scan on one or more host IDs."""
        tok = await _resolve_agent_token(rt, "fleet:scan")
        if not host_ids:
            return {"status": "error", "detail": "host_ids must contain at least one host ID."}
        if "fleet:scan" in (tok.approval_scopes or []):
            async with rt.session_factory() as session:
                payload_dict = await build_approval_payload(
                    session, host_ids=host_ids, job_type="inventory"
                )
                approval = PendingApproval(
                    token_name=tok.name,
                    action="trigger_inventory",
                    required_scope="fleet:scan",
                    payload=payload_dict,
                    status="pending",
                )
                session.add(approval)
                await session.commit()
                branding = await load_branding(session, rt.settings)
                await notify_event(
                    session,
                    rt.vault,
                    branding,
                    event="approval_pending",
                    title=f"MCP Approval Needed: {tok.name} -> inventory scan",
                    body=f"Approval ID: {approval.id}\nHosts: {', '.join(payload_dict.get('host_names') or host_ids)}",
                )
                return {"status": "pending_approval", "approval_id": approval.id}
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=host_ids,
            job_type="inventory",
            job_name="AI Agent Inventory Scan",
            triggered_by=f"mcp:{tok.name}",
        )
        async with rt.session_factory() as session:
            await record_audit(
                session,
                actor=f"mcp:{tok.name}",
                action="mcp_scan_started",
                target=f"{len(host_ids)} host(s)",
                summary=f"run={run_id[:8]}",
            )
        return {"status": "started", "run_id": run_id}

    @mcp.tool()
    async def fleet_run_job(template_name: str, host_ids: list[str]) -> dict[str, Any]:
        """Run a saved Job Template against target host IDs (respects human-in-the-loop approval gates)."""
        tok = await _resolve_agent_token(rt, "fleet:run")
        if not host_ids:
            return {"status": "error", "detail": "host_ids must contain at least one host ID."}
        async with rt.session_factory() as session:
            tpl = (
                await session.execute(select(JobTemplate).where(JobTemplate.name == template_name))
            ).scalar_one_or_none()
            if not tpl:
                return {"status": "error", "detail": f"Job template '{template_name}' not found."}

            if "fleet:run" in (tok.approval_scopes or []):
                payload_dict = await build_approval_payload(
                    session, host_ids=host_ids, template=tpl
                )
                approval = PendingApproval(
                    token_name=tok.name,
                    action="run_job",
                    required_scope="fleet:run",
                    payload=payload_dict,
                    status="pending",
                )
                session.add(approval)
                await session.commit()
                branding = await load_branding(session, rt.settings)
                await notify_event(
                    session,
                    rt.vault,
                    branding,
                    event="approval_pending",
                    title=f"MCP Approval Needed: {tok.name} -> {template_name}",
                    body=f"Approval ID: {approval.id}\nHosts: {', '.join(payload_dict.get('host_names') or host_ids)}",
                )
                await record_audit(
                    session,
                    actor=f"mcp:{tok.name}",
                    action="mcp_approval_queued",
                    target=template_name,
                    status="pending",
                    summary=f"Queued approval {approval.id}",
                )
                return {"status": "pending_approval", "approval_id": approval.id}

            run_id = await rt.orchestrator.start_from_template(
                tpl.id, target_selector={"host_ids": host_ids}, triggered_by=f"mcp:{tok.name}"
            )
            await record_audit(
                session,
                actor=f"mcp:{tok.name}",
                action="mcp_run_started",
                target=template_name,
                summary=f"run={run_id[:8]} hosts={len(host_ids)}",
            )
            return {"status": "started", "run_id": run_id}

    return mcp
