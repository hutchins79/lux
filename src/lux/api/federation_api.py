"""Multi-Instance Federation API: Direct Pull snapshots, Outbound Spoke Relay push, and job proxy."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from lux.branding.service import load_branding
from lux.db.models import ApiToken, JobRun, PendingApproval, RemoteInstance
from lux.notifications.dispatcher import notify_event
from lux.security.auth import hash_token
from lux.transport.federation import build_local_federation_snapshot, ingest_remote_snapshot
from lux.web.deps import build_approval_payload, get_runtime, record_audit

router = APIRouter(prefix="/api/v1/federation", tags=["federation"])


class RemoteExecuteRequest(BaseModel):
    host_id: str = Field(..., min_length=1)
    job_type: str = "inventory"
    config: dict[str, Any] = {}


async def _get_session(request: Request):
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        yield session


async def _verify_api_token_for_federation(
    authorization: str | None,
    session: AsyncSession,
    required_scope: str,
) -> ApiToken:
    """Authenticate Direct Pull / Execute calls using a scoped ApiToken only."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing federation Bearer token.")
    raw = authorization.removeprefix("Bearer ").strip()
    th = hash_token(raw)

    api_tok = (
        await session.execute(select(ApiToken).where(ApiToken.token_hash == th, ApiToken.is_active.is_(True)))
    ).scalar_one_or_none()
    if not api_tok:
        raise HTTPException(status_code=401, detail="Invalid federation API token.")

    scopes = list(api_tok.scopes or [])
    if required_scope not in scopes:
        raise HTTPException(status_code=403, detail=f"Token '{api_tok.name}' lacks scope '{required_scope}'.")
    api_tok.last_used_at = datetime.now(UTC)
    await session.commit()
    return api_tok


@router.get("/snapshot")
async def export_snapshot(
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Direct Pull endpoint called by a Hub Lux instance to sync this site's assets."""
    await _verify_api_token_for_federation(authorization, session, "fleet:read")
    rt = get_runtime(request)
    branding = await load_branding(session, rt.settings)
    return await build_local_federation_snapshot(session, branding.instance_name)


@router.post("/sync")
async def receive_spoke_push(
    payload: dict[str, Any],
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Outbound Spoke Relay endpoint: remote Lux pushes its snapshot using its dedicated spoke token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing spoke federation token.")
    raw = authorization.removeprefix("Bearer ").strip()
    th = hash_token(raw)
    instance = (
        await session.execute(
            select(RemoteInstance).where(
                RemoteInstance.token_hash == th,
                RemoteInstance.mode == "spoke_relay",
            )
        )
    ).scalar_one_or_none()
    if not instance:
        raise HTTPException(status_code=401, detail="Unknown spoke federation token.")
    count = await ingest_remote_snapshot(session, instance, payload)
    await record_audit(
        session,
        actor=f"spoke:{instance.slug}",
        action="federation_sync",
        target=instance.name,
        summary=f"Synced {count} host(s) via outbound spoke relay",
    )
    return {"status": "ok", "synced_hosts": count, "instance": instance.slug}


_ALLOWED_FED_JOB_TYPES = frozenset(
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
_STRIPPED_FED_CONFIG_KEYS = frozenset({"delete_host_on_success", "revoke_agent_on_success"})


@router.post("/execute")
async def execute_remote_job(
    body: RemoteExecuteRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Direct Pull remote execution proxy — enforces ApiToken scopes and approval gates."""
    if body.job_type not in _ALLOWED_FED_JOB_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported or disallowed federated job_type '{body.job_type}'.",
        )
    safe_config = {k: v for k, v in (body.config or {}).items() if k not in _STRIPPED_FED_CONFIG_KEYS}
    required_scope = "fleet:scan" if body.job_type == "inventory" else "fleet:run"
    tok = await _verify_api_token_for_federation(authorization, session, required_scope)
    rt = get_runtime(request)

    if required_scope in (tok.approval_scopes or []):
        payload_dict = await build_approval_payload(
            session,
            host_ids=[body.host_id],
            job_type=body.job_type,
            config=safe_config,
        )
        approval = PendingApproval(
            token_name=tok.name,
            action="federation_execute",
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
            title=f"Approval Needed: {tok.name} requested remote {body.job_type}",
            body=f"Approval ID: {approval.id}\nHost: {', '.join(payload_dict.get('host_names') or [body.host_id])}",
        )
        await record_audit(
            session,
            actor=f"federation:{tok.name}",
            action="federation_approval_queued",
            target=body.host_id,
            status="pending",
            summary=f"Queued approval {approval.id}",
        )
        return {"status": "pending_approval", "approval_id": approval.id}

    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=[body.host_id],
            job_type=body.job_type,
            job_name=f"Federated {body.job_type}",
            config=safe_config,
            triggered_by=f"federation:{tok.name}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    await record_audit(
        session,
        actor=f"federation:{tok.name}",
        action="federation_execute",
        target=body.host_id,
        summary=f"job_type={body.job_type} run_id={run_id}",
    )
    return {"status": "started", "run_id": run_id}


@router.get("/runs/{run_id}")
async def get_federated_run(
    run_id: str,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Return status and logs of a federated run so a Hub can stream remote progress."""
    await _verify_api_token_for_federation(authorization, session, "fleet:read")
    run = (
        await session.execute(select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id))
    ).scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Run not found.")
    return {
        "id": run.id,
        "status": run.status,
        "job_name": run.job_name,
        "job_type": run.job_type,
        "summary": run.summary or {},
        "results": [
            {
                "id": r.id,
                "hostname": r.hostname,
                "status": r.status,
                "exit_code": r.exit_code,
                "rebooted": r.rebooted,
                "stdout_log": r.stdout_log,
                "stderr_log": r.stderr_log,
            }
            for r in run.results
        ],
    }
