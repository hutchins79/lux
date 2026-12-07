"""Multi-Instance Federation API: Direct Pull snapshots, Outbound Spoke Relay push, and job proxy."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.branding.service import load_branding
from lux.db.models import ApiToken, RemoteInstance
from lux.security.auth import hash_token
from lux.transport.federation import build_local_federation_snapshot, ingest_remote_snapshot
from lux.web.deps import get_runtime, record_audit

router = APIRouter(prefix="/api/v1/federation", tags=["federation"])


class RemoteExecuteRequest(BaseModel):
    host_id: str
    job_type: str = "inventory"
    config: dict[str, Any] = {}


async def _get_session(request: Request):
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        yield session


async def _verify_api_or_fed_token(
    authorization: str | None,
    session: AsyncSession,
    required_scope: str,
) -> tuple[str, list[str]]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing federation Bearer token.")
    raw = authorization.removeprefix("Bearer ").strip()
    th = hash_token(raw)

    # Allow either a dedicated ApiToken (with fleet:read / fleet:run) or RemoteInstance token
    api_tok = (
        await session.execute(select(ApiToken).where(ApiToken.token_hash == th, ApiToken.is_active.is_(True)))
    ).scalar_one_or_none()
    if api_tok:
        scopes = list(api_tok.scopes or [])
        if required_scope in scopes or (required_scope == "fed:read" and "fleet:read" in scopes) or (
            required_scope == "fed:run" and "fleet:run" in scopes
        ):
            return api_tok.name, scopes
        raise HTTPException(status_code=403, detail=f"Token lacks scope '{required_scope}'.")

    inst = (await session.execute(select(RemoteInstance).where(RemoteInstance.token_hash == th))).scalar_one_or_none()
    if inst:
        scopes = list(inst.permissions or [])
        if required_scope in scopes:
            return inst.name, scopes
        raise HTTPException(status_code=403, detail=f"Federation token lacks '{required_scope}'.")

    raise HTTPException(status_code=401, detail="Invalid federation token.")


@router.get("/snapshot")
async def export_snapshot(
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Direct Pull endpoint called by a Hub Lux instance to sync this site's fleet."""
    await _verify_api_or_fed_token(authorization, session, "fed:read")
    rt = get_runtime(request)
    branding = await load_branding(session, rt.settings)
    return await build_local_federation_snapshot(session, branding.instance_name)


@router.post("/sync")
async def receive_spoke_push(
    payload: dict[str, Any],
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Outbound Spoke Relay endpoint: remote Lux (e.g. Work LAN) pushes its fleet snapshot here."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing spoke federation token.")
    raw = authorization.removeprefix("Bearer ").strip()
    th = hash_token(raw)
    instance = (
        await session.execute(select(RemoteInstance).where(RemoteInstance.token_hash == th))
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


@router.post("/execute")
async def execute_remote_job(
    body: RemoteExecuteRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    """Direct Pull remote execution proxy triggered by a federated Hub dashboard."""
    actor, _ = await _verify_api_or_fed_token(authorization, session, "fed:run")
    rt = get_runtime(request)
    run_id = await rt.orchestrator.create_and_start_run(
        host_ids=[body.host_id],
        job_type=body.job_type,
        job_name=f"Federated {body.job_type}",
        config=body.config,
        triggered_by=f"federation:{actor}",
    )
    return {"status": "started", "run_id": run_id}
