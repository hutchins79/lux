"""Public OpenAPI REST API (/api/v1) for Command Center, external dashboards, and AI agents."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from lux import __version__
from lux.branding.service import load_branding
from lux.db.models import (
    ApiToken,
    Host,
    InstalledSoftware,
    JobRun,
    JobTemplate,
    PendingApproval,
    RemoteInstance,
)
from lux.notifications.dispatcher import notify_event
from lux.security.auth import hash_token
from lux.web.deps import build_approval_payload, get_runtime, record_audit

router = APIRouter(prefix="/api/v1", tags=["api"])

ALLOWED_API_JOB_TYPES = frozenset(
    {
        "inventory",
        "os_update",
        "package",
        "patch_chain",
        "script",
        "docker_update",
        "system_cleanup",
        "reboot",
        "self_update",
    }
)
_STRIPPED_INTERNAL_CONFIG_KEYS = frozenset({"delete_host_on_success", "revoke_agent_on_success"})


class ApiRunJobRequest(BaseModel):
    template_name: str | None = None
    job_type: str = "inventory"
    host_ids: list[str] = Field(..., min_length=1)
    config: dict[str, Any] = {}


async def _get_session(request: Request):
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        yield session


async def authenticate_api_token(
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> ApiToken:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer API token required.")
    raw = authorization.removeprefix("Bearer ").strip()
    token_h = hash_token(raw)
    tok = (
        await session.execute(select(ApiToken).where(ApiToken.token_hash == token_h, ApiToken.is_active.is_(True)))
    ).scalar_one_or_none()
    if not tok:
        raise HTTPException(status_code=401, detail="Invalid or revoked API token.")
    tok.last_used_at = datetime.now(UTC)
    await session.commit()
    return tok


def _require_scope(token: ApiToken, scope: str) -> None:
    if scope not in (token.scopes or []):
        raise HTTPException(status_code=403, detail=f"Token '{token.name}' does not have scope '{scope}'.")


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/summary")
async def fleet_summary(
    request: Request,
    token: ApiToken = Depends(authenticate_api_token),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    _require_scope(token, "fleet:read")
    rt = get_runtime(request)
    branding = await load_branding(session, rt.settings)
    hosts = (
        await session.execute(select(Host).where(Host.status != "ignored"))
    ).scalars().all()
    instances = (await session.execute(select(RemoteInstance))).scalars().all()
    return {
        "brand": branding.brand_name,
        "instance_name": branding.instance_name,
        "version": __version__,
        "total_hosts": len(hosts),
        "active_hosts": sum(1 for h in hosts if h.status == "active"),
        "windows_hosts": sum(1 for h in hosts if h.os_family == "windows"),
        "linux_hosts": sum(1 for h in hosts if h.os_family == "linux"),
        "agent_online": sum(1 for h in hosts if h.agent_online),
        "hosts_with_pending_updates": sum(1 for h in hosts if h.pending_updates_count > 0),
        "total_pending_updates": sum(h.pending_updates_count for h in hosts),
        "reboot_required": sum(1 for h in hosts if h.reboot_required),
        "remote_instances": [
            {"id": i.id, "name": i.name, "slug": i.slug, "status": i.status, "mode": i.mode}
            for i in instances
        ],
    }


@router.get("/hosts")
async def list_hosts(
    os_family: str | None = Query(default=None),
    instance: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    token: ApiToken = Depends(authenticate_api_token),
    session: AsyncSession = Depends(_get_session),
) -> list[dict[str, Any]]:
    _require_scope(token, "fleet:read")
    q = select(Host).options(selectinload(Host.facts), selectinload(Host.remote_instance)).where(Host.status != "ignored")
    if os_family in ("windows", "linux"):
        q = q.where(Host.os_family == os_family)
    if instance == "local":
        q = q.where(Host.remote_instance_id.is_(None))
    elif instance:
        q = q.join(RemoteInstance).where(RemoteInstance.slug == instance)
    hosts = (await session.execute(q.order_by(Host.hostname))).scalars().all()
    if tag:
        hosts = [h for h in hosts if tag in (h.tags or [])]
    return [
        {
            "id": h.id,
            "hostname": h.hostname,
            "address": h.address,
            "instance": h.remote_instance.slug if h.remote_instance else "local",
            "transport_mode": h.transport_mode,
            "agent_online": h.agent_online,
            "os_family": h.os_family,
            "server_type": h.server_type or "server",
            "os_version": h.os_version_summary,
            "domain_or_workgroup": h.domain_or_workgroup,
            "status": h.status,
            "pending_updates": h.pending_updates_count,
            "reboot_required": h.reboot_required,
            "disk_max_used_pct": h.disk_max_used_pct,
            "tags": h.tags or [],
            "facts": [
                {"probe": f.probe_slug, "badge": f.summary_badge, "status": f.status, "data": f.data}
                for f in h.facts
            ],
            "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
        }
        for h in hosts
    ]


@router.get("/software")
async def search_software(
    q: str = Query(..., min_length=1),
    token: ApiToken = Depends(authenticate_api_token),
    session: AsyncSession = Depends(_get_session),
) -> list[dict[str, Any]]:
    _require_scope(token, "fleet:read")
    rows = (
        await session.execute(
            select(InstalledSoftware, Host.hostname)
            .join(Host, Host.id == InstalledSoftware.host_id)
            .where(InstalledSoftware.name.ilike(f"%{q}%"))
            .order_by(InstalledSoftware.name, Host.hostname)
            .limit(200)
        )
    ).all()
    return [
        {"hostname": hostname, "name": sw.name, "version": sw.version, "publisher": sw.publisher}
        for sw, hostname in rows
    ]


@router.get("/runs")
async def list_runs(
    limit: int = Query(default=25, ge=1, le=200),
    token: ApiToken = Depends(authenticate_api_token),
    session: AsyncSession = Depends(_get_session),
) -> list[dict[str, Any]]:
    _require_scope(token, "fleet:read")
    runs = (await session.execute(select(JobRun).order_by(JobRun.started_at.desc()).limit(limit))).scalars().all()
    return [
        {
            "id": r.id,
            "job_name": r.job_name,
            "job_type": r.job_type,
            "status": r.status,
            "triggered_by": r.triggered_by,
            "summary": r.summary,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        }
        for r in runs
    ]


@router.post("/jobs/run")
async def api_trigger_job(
    body: ApiRunJobRequest,
    request: Request,
    token: ApiToken = Depends(authenticate_api_token),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    if not body.template_name and body.job_type not in ALLOWED_API_JOB_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported or disallowed API job_type '{body.job_type}'.",
        )
    safe_config = {k: v for k, v in (body.config or {}).items() if k not in _STRIPPED_INTERNAL_CONFIG_KEYS}
    required_scope = "fleet:scan" if body.job_type == "inventory" and not body.template_name else "fleet:run"
    _require_scope(token, required_scope)
    rt = get_runtime(request)

    if required_scope in (token.approval_scopes or []):
        tpl_obj = None
        if body.template_name:
            tpl_obj = (
                await session.execute(select(JobTemplate).where(JobTemplate.name == body.template_name))
            ).scalar_one_or_none()
            if not tpl_obj:
                raise HTTPException(status_code=404, detail=f"Job template '{body.template_name}' not found.")
        payload_dict = await build_approval_payload(
            session,
            host_ids=body.host_ids,
            job_type=body.job_type,
            config=safe_config,
            template=tpl_obj,
        )
        approval = PendingApproval(
            token_name=token.name,
            action="run_job",
            required_scope=required_scope,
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
            title=f"Approval Needed: {token.name} requested {body.template_name or body.job_type}",
            body=f"Approval ID: {approval.id}\nTargets: {', '.join(payload_dict.get('host_names') or body.host_ids)}",
        )
        await record_audit(
            session,
            actor=f"api:{token.name}",
            action="job_approval_queued",
            target=",".join(body.host_ids),
            status="pending",
            summary=f"Queued approval {approval.id}",
        )
        return {"status": "pending_approval", "approval_id": approval.id}

    try:
        if body.template_name:
            tpl = (
                await session.execute(select(JobTemplate).where(JobTemplate.name == body.template_name))
            ).scalar_one_or_none()
            if not tpl:
                raise HTTPException(status_code=404, detail=f"Job template '{body.template_name}' not found.")
            run_id = await rt.orchestrator.start_from_template(
                tpl.id, target_selector={"host_ids": body.host_ids}, triggered_by=f"api:{token.name}"
            )
        else:
            run_id = await rt.orchestrator.create_and_start_run(
                host_ids=body.host_ids,
                job_type=body.job_type,
                job_name=f"API {body.job_type}",
                config=safe_config,
                triggered_by=f"api:{token.name}",
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    await record_audit(
        session,
        actor=f"api:{token.name}",
        action="api_run_started",
        target=body.template_name or body.job_type,
        summary=f"run={run_id[:8]} hosts={len(body.host_ids)}",
    )
    return {"status": "started", "run_id": run_id}
