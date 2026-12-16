"""API endpoints for compiled lux-agent enrollment, HTTPS push check-in, SSE pull stream, and staging."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from lux import __version__
from lux.collectors.ingest import ingest_host_inventory
from lux.db.models import AgentEnrollment, Artifact, Host
from lux.security.auth import generate_prefixed_token, hash_token
from lux.web.deps import get_runtime, record_audit

router = APIRouter(prefix="/api/v1/agent", tags=["agent"])


class EnrollRequest(BaseModel):
    enrollment_token: str
    hostname: str = Field(..., min_length=1, max_length=255)
    os_family: str = "unknown"
    address: str = ""
    agent_version: str = "0.1.0"


class CheckinRequest(BaseModel):
    agent_version: str = "0.1.0"
    timestamp: str | None = None
    inventory: dict[str, Any] | None = None


class JobLogRequest(BaseModel):
    stream: str = "stdout"
    chunk: str = ""


class JobCompleteRequest(BaseModel):
    exit_code: int = 0
    rebooted: bool = False


async def _get_session(request: Request):
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        yield session


async def _authenticate_agent(
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(_get_session),
) -> Host:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing agent Bearer token.")
    raw = authorization.removeprefix("Bearer ").strip()
    token_h = hash_token(raw)
    host = (await session.execute(select(Host).where(Host.agent_token_hash == token_h))).scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=401, detail="Invalid agent token.")
    return host


@router.post("/enroll")
async def enroll_agent(
    body: EnrollRequest,
    request: Request,
    session: AsyncSession = Depends(_get_session),
) -> dict[str, str]:
    token_h = hash_token(body.enrollment_token.strip())
    enrollment = (
        await session.execute(
            select(AgentEnrollment).where(
                AgentEnrollment.token_hash == token_h,
                AgentEnrollment.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if not enrollment:
        raise HTTPException(status_code=403, detail="Invalid or inactive enrollment token.")

    now = datetime.now(UTC)
    if enrollment.expires_at:
        exp = enrollment.expires_at if enrollment.expires_at.tzinfo else enrollment.expires_at.replace(tzinfo=UTC)
        if exp < now:
            raise HTTPException(status_code=403, detail="Enrollment token has expired.")
    hostname = body.hostname.strip()[:255]
    if not hostname:
        raise HTTPException(status_code=400, detail="Hostname must not be blank.")

    # Atomic conditional increment prevents concurrent enrollment race past max_uses
    inc_stmt = (
        update(AgentEnrollment)
        .where(
            AgentEnrollment.id == enrollment.id,
            AgentEnrollment.is_active.is_(True),
            (AgentEnrollment.max_uses.is_(None)) | (AgentEnrollment.use_count < AgentEnrollment.max_uses),
        )
        .values(use_count=AgentEnrollment.use_count + 1)
    )
    inc_res = await session.execute(inc_stmt)
    if inc_res.rowcount != 1:
        await session.rollback()
        raise HTTPException(status_code=403, detail="Enrollment token usage limit reached.")

    full_token, _, agent_hash = generate_prefixed_token("lux_agt")
    client_ip = body.address or (request.client.host if request.client else "0.0.0.0")

    existing = (
        await session.execute(
            select(Host).where(Host.remote_instance_id.is_(None), Host.hostname == hostname)
        )
    ).scalar_one_or_none()

    if existing:
        if existing.agent_token_hash:
            await session.rollback()
            raise HTTPException(
                status_code=409,
                detail=f"Host '{hostname}' already has an enrolled agent. Revoke or remove it before re-enrolling.",
            )
        # Security (S6): Never silently merge/hijack an existing SSH-managed host by hostname.
        # Create a separate agent host record so enrollment tokens cannot redirect jobs from SSH hosts.
        hostname = f"{hostname[:240]}-agent-{secrets.token_hex(2)}"

    host = Host(
        hostname=hostname,
        address=client_ip,
        transport_mode="agent",
        agent_token_hash=agent_hash,
        agent_version=body.agent_version[:32],
        agent_online=True,
        os_family=body.os_family if body.os_family in ("windows", "linux") else "unknown",
        network_id=enrollment.network_id,
        tags=list(enrollment.default_tags or []),
        status="active",
        last_seen_at=now,
    )
    session.add(host)

    await session.commit()
    await record_audit(
        session,
        actor=f"agent:{hostname}",
        action="agent_enrolled",
        target=hostname,
        summary=f"Enrolled via '{enrollment.label}' (v{body.agent_version})",
    )
    return {"host_id": host.id, "agent_token": full_token}


@router.post("/checkin")
async def agent_checkin(
    body: CheckinRequest,
    request: Request,
    host: Host = Depends(_authenticate_agent),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, Any]:
    rt = get_runtime(request)
    live = rt.agent_gateway.is_connected(host.id)
    host.agent_version = body.agent_version[:32]
    host.agent_online = live
    host.last_seen_at = datetime.now(UTC)
    if host.status in ("discovered", "offline"):
        host.status = "active"

    if body.inventory:
        await ingest_host_inventory(session, host, body.inventory, mark_agent_online=live)
    else:
        await session.commit()
    return {"status": "ok", "host_id": host.id}


@router.get("/stream")
async def agent_event_stream(
    request: Request,
    authorization: str | None = Header(default=None),
) -> StreamingResponse:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing agent Bearer token.")
    raw = authorization.removeprefix("Bearer ").strip()
    token_h = hash_token(raw)
    rt = get_runtime(request)

    # Authenticate and mark online in a short-lived DB session so we never pin a SQLite connection during SSE.
    async with rt.session_factory() as session:
        host = (await session.execute(select(Host).where(Host.agent_token_hash == token_h))).scalar_one_or_none()
        if not host:
            raise HTTPException(status_code=401, detail="Invalid agent token.")
        host.agent_online = True
        host.last_seen_at = datetime.now(UTC)
        host_id = host.id
        await session.commit()

    async def _gen():
        try:
            async for chunk in rt.agent_gateway.stream_events(host_id):
                yield chunk
        finally:
            if not rt.agent_gateway.is_connected(host_id):
                async with rt.session_factory() as s:
                    h = await s.get(Host, host_id)
                    if h:
                        h.agent_online = False
                        await s.commit()

    return StreamingResponse(_gen(), media_type="text/event-stream")


@router.get("/jobs/next")
async def agent_poll_next_job(
    request: Request,
    host: Host = Depends(_authenticate_agent),
) -> dict[str, Any]:
    rt = get_runtime(request)
    job = rt.agent_gateway.pop_next_offline_job(host.id)
    return {"job": job}


@router.post("/jobs/{result_id}/log")
async def agent_push_log(
    result_id: str,
    body: JobLogRequest,
    request: Request,
    host: Host = Depends(_authenticate_agent),
) -> dict[str, str]:
    rt = get_runtime(request)
    active = rt.agent_gateway.get_active_job(result_id)
    if not active or active.host_id != host.id:
        raise HTTPException(status_code=404, detail="Active job not found for host.")
    rt.agent_gateway.append_log(result_id, body.stream, body.chunk)
    await rt.orchestrator.publish_event(
        active.run_id,
        {"type": "log", "result_id": result_id, "stream": body.stream, "line": body.chunk},
    )
    return {"status": "ok"}


@router.post("/jobs/{result_id}/complete")
async def agent_complete_job(
    result_id: str,
    body: JobCompleteRequest,
    request: Request,
    host: Host = Depends(_authenticate_agent),
) -> dict[str, str]:
    rt = get_runtime(request)
    active = rt.agent_gateway.get_active_job(result_id)
    if not active or active.host_id != host.id:
        raise HTTPException(status_code=404, detail="Active job not found for host.")
    rt.agent_gateway.complete_job(result_id, body.exit_code, rebooted=body.rebooted)
    return {"status": "ok"}


@router.get("/artifacts/{artifact_id}")
async def agent_download_artifact(
    artifact_id: str,
    request: Request,
    host: Host = Depends(_authenticate_agent),
    session: AsyncSession = Depends(_get_session),
) -> FileResponse:
    rt = get_runtime(request)
    if not rt.agent_gateway.is_artifact_authorized_for_host(host.id, artifact_id):
        raise HTTPException(
            status_code=403,
            detail="Artifact is not authorized for any active job on this host.",
        )
    art = await session.get(Artifact, artifact_id)
    if not art:
        raise HTTPException(status_code=404, detail="Artifact not found.")
    full_path = (rt.settings.vault_dir / art.rel_path).resolve()
    if not full_path.is_file() or not full_path.is_relative_to(rt.settings.vault_dir.resolve()):
        raise HTTPException(status_code=404, detail="Artifact file missing on disk.")
    return FileResponse(path=full_path, filename=art.filename, headers={"X-Lux-SHA256": art.sha256})


@router.post("/rotate-token")
async def agent_rotate_token(
    request: Request,
    host: Host = Depends(_authenticate_agent),
    session: AsyncSession = Depends(_get_session),
) -> dict[str, str]:
    """Rotate an enrolled compiled agent's static Bearer token (S5)."""
    _ = request
    new_token, _, new_hash = generate_prefixed_token("lux_agt")
    host.agent_token_hash = new_hash
    await session.commit()
    await record_audit(
        session,
        actor=f"agent:{host.hostname}",
        action="agent_token_rotated",
        target=host.hostname,
    )
    return {"agent_token": new_token}


@router.get("/version")
async def agent_latest_version(
    request: Request,
    os_name: str = "linux",
    arch: str = "amd64",
    host: Host = Depends(_authenticate_agent),
) -> dict[str, Any]:
    """Return latest server-bundled lux-agent version, download path, and SHA-256 from build manifest (B15)."""
    from lux.transport.agent_hub import load_agent_manifest

    _ = host
    rt = get_runtime(request)
    os_clean = "windows" if os_name.lower() == "windows" else "linux"
    arch_clean = "arm64" if arch.lower() == "arm64" else "amd64"
    ext = ".exe" if os_clean == "windows" else ""
    filename = f"lux-agent-{os_clean}-{arch_clean}{ext}"
    binary = (rt.settings.downloads_dir / filename).resolve()
    manifest = load_agent_manifest(rt.settings.downloads_dir)
    manifest_ver = str(manifest.get("version") or "").strip() or __version__
    sha256 = ""
    available = False
    if binary.is_file() and binary.is_relative_to(rt.settings.downloads_dir.resolve()):
        available = True
        sha256 = str((manifest.get("binaries") or {}).get(filename, {}).get("sha256") or "")
        if not sha256:
            h = hashlib.sha256()
            with binary.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            sha256 = h.hexdigest()
    return {
        "version": manifest_ver,
        "filename": filename,
        "download_path": f"/downloads/{filename}",
        "sha256": sha256,
        "available": available,
    }
