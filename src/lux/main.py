"""FastAPI application entry point: mounts Web UI, REST API, Agent/Federation gateways, and MCP Portal."""

from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, update

from lux import __version__
from lux.api.agent_api import router as agent_api_router
from lux.api.federation_api import router as federation_api_router
from lux.api.v1 import router as api_v1_router
from lux.config import Settings, get_settings
from lux.db.models import Host, HostRunResult, JobRun, Schedule, User
from lux.db.session import create_engine_and_sessionmaker, init_db
from lux.mcp.server import MCPBearerAuthMiddleware, build_mcp_server
from lux.scheduler.cron import BackgroundScheduler
from lux.web.deps import (
    STATIC_DIR,
    build_runtime,
    ensure_initial_admin_password,
    ensure_starter_templates,
    is_trusted_proxy_ip,
)
from lux.web.router_fleet import router as fleet_router
from lux.web.router_jobs import router as jobs_router
from lux.web.router_networks import router as networks_router
from lux.web.router_settings import router as settings_router

log = logging.getLogger("lux.main")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    cfg.ensure_directories()
    engine, session_factory = create_engine_and_sessionmaker(cfg.database_url)
    runtime = build_runtime(cfg, engine, session_factory)

    async def _run_schedule(schedule_id: str) -> None:
        async with session_factory() as session:
            sched = await session.get(Schedule, schedule_id)
            if not sched or not sched.is_enabled:
                return
            # Overlap guard (B8): skip if a previous run from this schedule is still active
            active_run = (
                await session.execute(
                    select(JobRun.id)
                    .where(
                        JobRun.job_template_id == sched.job_template_id,
                        JobRun.triggered_by == f"schedule:{sched.name}",
                        JobRun.status.in_(("running", "queued", "paused_canary")),
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            if active_run:
                log.warning(
                    "Skipping overlapping scheduled run '%s': prior run %s is still active.",
                    sched.name,
                    active_run,
                )
                return
            try:
                await runtime.orchestrator.start_from_template(
                    sched.job_template_id,
                    target_selector=sched.target_selector or {},
                    triggered_by=f"schedule:{sched.name}",
                )
            except Exception as exc:
                log.warning("Scheduled run '%s' failed to launch: %s", sched.name, exc)

    runtime.scheduler = BackgroundScheduler(
        session_factory, cfg, runtime.vault, _run_schedule, agent_gateway=runtime.agent_gateway
    )

    mcp_server = build_mcp_server(runtime)
    mcp_http_app = mcp_server.http_app(path="/")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await init_db(engine)
        async with session_factory() as session:
            await ensure_initial_admin_password(session, cfg)
            await ensure_starter_templates(session)
            # No live SSE agent streams survive a server restart; clear stale online flags.
            await session.execute(update(Host).where(Host.agent_online.is_(True)).values(agent_online=False))
            # Recover orphaned in-flight runs left behind by a server restart or crash (B1).
            orphan_runs = (
                await session.execute(
                    select(JobRun).where(JobRun.status.in_(("running", "queued", "paused_canary")))
                )
            ).scalars().all()
            if orphan_runs:
                now_utc = datetime.now(UTC)
                orphan_ids = [r.id for r in orphan_runs]
                orphan_results = (
                    await session.execute(
                        select(HostRunResult).where(
                            HostRunResult.job_run_id.in_(orphan_ids),
                            HostRunResult.status.in_(("running", "pending")),
                        )
                    )
                ).scalars().all()
                for res in orphan_results:
                    res.status = "failed"
                    res.exit_code = 1
                    existing_err = (res.stderr_log or "").rstrip()
                    res.stderr_log = (
                        f"{existing_err}\nInterrupted: Lux server restarted while job was in progress.\n"
                        if existing_err
                        else "Interrupted: Lux server restarted while job was in progress.\n"
                    )
                    res.finished_at = now_utc
                for run in orphan_runs:
                    run.status = "interrupted"
                    run.finished_at = now_utc
                log.warning("Recovered %d orphaned job run(s) on startup.", len(orphan_runs))
            await session.commit()
        runtime.scheduler.start()
        async with mcp_http_app.lifespan(mcp_http_app):
            yield
        await runtime.scheduler.stop()
        await engine.dispose()

    app = FastAPI(
        title=f"{cfg.brand_name} — {cfg.brand_tagline}",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if cfg.enable_openapi else None,
        redoc_url="/redoc" if cfg.enable_openapi else None,
        openapi_url="/openapi.json" if cfg.enable_openapi else None,
    )
    app.state.runtime = runtime

    @app.middleware("http")
    async def _security_and_session(request: Request, call_next):
        path = request.url.path
        if not path.startswith(("/static/", "/api/v1/", "/mcp")):
            resolved_auth: tuple[str, str] | None = None
            header_name = runtime.settings.trusted_auth_header.strip()
            client_ip = request.client.host if request.client else None
            proxy_ok = bool(header_name) and is_trusted_proxy_ip(client_ip, runtime.settings.trusted_proxy_cidrs)
            if proxy_ok and runtime.settings.trusted_auth_secret.strip():
                supplied_secret = request.headers.get("X-Lux-Proxy-Secret", "").strip()
                proxy_ok = bool(supplied_secret) and secrets.compare_digest(
                    supplied_secret, runtime.settings.trusted_auth_secret.strip()
                )
            fwd = request.headers.get(header_name, "").strip() if proxy_ok else ""
            if fwd:
                async with session_factory() as session:
                    user_row = (
                        await session.execute(select(User).where(User.username == fwd))
                    ).scalar_one_or_none()
                    if user_row:
                        if user_row.is_active:
                            resolved_auth = (user_row.username, user_row.role or "viewer")
                    elif runtime.settings.allow_sso_auto_viewer:
                        resolved_auth = (fwd, "viewer")
            else:
                cookie = request.cookies.get("lux_session")
                parsed = runtime.signer.verify_session_cookie_data(cookie)
                if parsed:
                    uname, _cookie_role, sv = parsed
                    async with session_factory() as session:
                        user_row = (
                            await session.execute(select(User).where(User.username == uname))
                        ).scalar_one_or_none()
                        if user_row and user_row.is_active and sv is not None and user_row.session_version == sv:
                            resolved_auth = (user_row.username, user_row.role or "viewer")
            request.state.lux_auth = resolved_auth

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        # Strict air-gapped CSP for UI routes (allow OpenAPI docs assets if accessed)
        if not path.startswith(("/docs", "/redoc")):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;",
            )
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.mount("/mcp", MCPBearerAuthMiddleware(mcp_http_app, runtime))

    # API routers
    app.include_router(api_v1_router)
    app.include_router(agent_api_router)
    app.include_router(federation_api_router)

    # Web UI routers
    app.include_router(fleet_router)
    app.include_router(networks_router)
    app.include_router(jobs_router)
    app.include_router(settings_router)

    return app


app = create_app()
