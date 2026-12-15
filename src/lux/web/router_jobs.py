"""Web UI routes for Job Templates, Artifact Vault, Ordered Patch Chains, Live SSE Runs, and Schedules."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote_plus

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import selectinload

from lux.db.models import (
    Artifact,
    Host,
    HostRunResult,
    JobRun,
    JobTemplate,
    Network,
    PatchChain,
    PatchChainStep,
    Schedule,
)
from lux.runners.patch_chain import index_vault_directory, infer_artifact_kind, infer_version_tag
from lux.scheduler.cron import compute_next_run
from lux.web.deps import (
    get_runtime,
    record_audit,
    render_page,
    require_admin_or_redirect,
    require_csrf,
    require_role,
)

router = APIRouter()


def _format_duration(started_at, finished_at) -> str:
    if not started_at or not finished_at:
        return "—"
    s = started_at.replace(tzinfo=None)
    e = finished_at.replace(tzinfo=None)
    secs = max(0, int((e - s).total_seconds()))
    if secs < 60:
        return f"{secs}s"
    mins, rem = divmod(secs, 60)
    if mins < 60:
        return f"{mins}m {rem}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h {mins}m"


@router.get("/jobs")
async def jobs_page(
    request: Request,
    tab: str = "",
    run_host: str = "",
    run_status: str = "",
    run_type: str = "",
    run_q: str = "",
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)

    clean_tab = tab.strip()
    clean_host = run_host.strip()
    clean_status = run_status.strip()
    clean_type = run_type.strip()
    clean_q = run_q.strip()
    runs_filtered = bool(clean_host or clean_status or clean_type or clean_q)
    active_jobs_tab = "jobs-runs" if (clean_tab == "runs" or runs_filtered) else "jobs-templates"

    async with rt.session_factory() as session:
        templates_list = (await session.execute(select(JobTemplate).order_by(JobTemplate.name))).scalars().all()
        artifacts = (await session.execute(select(Artifact).order_by(Artifact.uploaded_at.desc()))).scalars().all()
        chains = (
            await session.execute(
                select(PatchChain)
                .options(selectinload(PatchChain.steps).selectinload(PatchChainStep.artifact))
                .order_by(PatchChain.name)
            )
        ).scalars().all()
        hosts = (
            await session.execute(
                select(Host)
                .options(selectinload(Host.remote_instance))
                .where(Host.status.in_(("active", "offline")))
                .order_by(Host.hostname)
            )
        ).scalars().all()
        filter_hosts = (await session.execute(select(Host).order_by(Host.hostname))).scalars().all()
        networks = (await session.execute(select(Network).order_by(Network.name))).scalars().all()

        run_stmt = select(JobRun).options(selectinload(JobRun.results))
        if clean_status:
            run_stmt = run_stmt.where(JobRun.status == clean_status)
        if clean_type:
            run_stmt = run_stmt.where(JobRun.job_type == clean_type)
        if clean_host:
            run_stmt = run_stmt.where(JobRun.results.any(HostRunResult.host_id == clean_host))
        if clean_q:
            like = f"%{clean_q}%"
            run_stmt = run_stmt.where(
                or_(
                    JobRun.job_name.ilike(like),
                    JobRun.id.ilike(like),
                    JobRun.triggered_by.ilike(like),
                    JobRun.results.any(HostRunResult.hostname.ilike(like)),
                )
            )
        runs = (await session.execute(run_stmt.order_by(JobRun.started_at.desc()).limit(100))).scalars().all()
        run_durations = {r.id: _format_duration(r.started_at, r.finished_at) for r in runs}

        return await render_page(
            request,
            session,
            "jobs.html",
            {
                "job_templates": templates_list,
                "artifacts": artifacts,
                "chains": chains,
                "hosts": hosts,
                "filter_hosts": filter_hosts,
                "networks": networks,
                "runs": runs,
                "run_durations": run_durations,
                "run_host": clean_host,
                "run_status": clean_status,
                "run_type": clean_type,
                "run_q": clean_q,
                "runs_filtered": runs_filtered,
                "active_jobs_tab": active_jobs_tab,
            },
            active_nav="jobs",
            username=auth,
        )


@router.post("/jobs/templates/create")
async def create_job_template(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    job_type: str = Form(...),
    os_filter: str = Form("any"),
    rollout_strategy: str = Form("parallel"),
    max_concurrency: int = Form(4),
    snapshot_before_run: str = Form(""),
    snapshot_retention: int = Form(2),
    reboot_policy: str = Form("never"),
    uso_refresh: str = Form(""),
    security_only: str = Form(""),
    artifact_id: str = Form(""),
    install_args: str = Form(""),
    chain_id: str = Form(""),
    script: str = Form(""),
    maint_opts_present: str = Form(""),
    skip_self_lux: str = Form(""),
    prune_dangling_after: str = Form(""),
    docker_prune: str = Form(""),
    docker_prune_all: str = Form(""),
    docker_prune_volumes: str = Form(""),
    kernel_cleanup: str = Form(""),
    journal_vacuum: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    resolved_install_args = install_args.strip()
    if job_type == "package" and not resolved_install_args and script.strip():
        resolved_install_args = script.strip()

    has_maint = maint_opts_present == "1"
    cfg = {
        "reboot_policy": reboot_policy,
        "uso_refresh": uso_refresh == "1",
        "security_only": security_only == "1",
        "artifact_id": artifact_id,
        "install_args": resolved_install_args,
        "chain_id": chain_id,
        "script": script,
        "skip_self_lux": (skip_self_lux == "1") if has_maint else True,
        "ignore_buildable": True,
        "remove_orphans": True,
        "prune_dangling_after": prune_dangling_after == "1",
        "docker_prune": (docker_prune == "1") if has_maint else True,
        "docker_prune_all": docker_prune_all == "1",
        "docker_prune_volumes": docker_prune_volumes == "1",
        "kernel_cleanup": (kernel_cleanup == "1") if has_maint else True,
        "journal_vacuum": (journal_vacuum == "1") if has_maint else True,
        "rescan_after": True,
    }
    async with rt.session_factory() as session:
        session.add(
            JobTemplate(
                name=name.strip(),
                description=description.strip(),
                job_type=job_type,
                os_filter=os_filter,
                config=cfg,
                snapshot_before_run=snapshot_before_run == "1",
                snapshot_retention=max(1, snapshot_retention),
                rollout_strategy=rollout_strategy,
                max_concurrency=max(1, max_concurrency),
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/jobs?err={quote_plus(f'Failed to create template: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="job_template_created", target=name.strip())
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Job template {name.strip()} saved.')}", status_code=303)


@router.post("/jobs/templates/{template_id}/edit")
async def edit_job_template(
    request: Request,
    template_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    description: str = Form(""),
    job_type: str = Form(...),
    os_filter: str = Form("any"),
    rollout_strategy: str = Form("parallel"),
    max_concurrency: int = Form(4),
    snapshot_before_run: str = Form(""),
    snapshot_retention: int = Form(2),
    reboot_policy: str = Form("never"),
    uso_refresh: str = Form(""),
    security_only: str = Form(""),
    verify_after_reboot: str = Form(""),
    artifact_id: str = Form(""),
    install_args: str = Form(""),
    chain_id: str = Form(""),
    script: str = Form(""),
    maint_opts_present: str = Form(""),
    skip_self_lux: str = Form(""),
    prune_dangling_after: str = Form(""),
    docker_prune: str = Form(""),
    docker_prune_all: str = Form(""),
    docker_prune_volumes: str = Form(""),
    kernel_cleanup: str = Form(""),
    journal_vacuum: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        tpl = await session.get(JobTemplate, template_id)
        if not tpl:
            return RedirectResponse(url=f"/jobs?err={quote_plus('Template not found.')}", status_code=303)
        tpl.name = name.strip()
        tpl.description = description.strip()
        tpl.job_type = job_type
        tpl.os_filter = os_filter
        tpl.rollout_strategy = rollout_strategy
        tpl.max_concurrency = max(1, max_concurrency)
        tpl.snapshot_before_run = snapshot_before_run == "1"
        tpl.snapshot_retention = max(1, snapshot_retention)
        prev_cfg = dict(tpl.config or {})
        has_maint = maint_opts_present == "1"
        tpl.config = {
            **prev_cfg,
            "reboot_policy": reboot_policy,
            "uso_refresh": uso_refresh == "1",
            "security_only": security_only == "1",
            "verify_after_reboot": verify_after_reboot == "1",
            "artifact_id": artifact_id,
            "install_args": install_args.strip(),
            "chain_id": chain_id,
            "script": script,
            "skip_self_lux": (skip_self_lux == "1") if has_maint else bool(prev_cfg.get("skip_self_lux", True)),
            "ignore_buildable": bool(prev_cfg.get("ignore_buildable", True)),
            "remove_orphans": bool(prev_cfg.get("remove_orphans", True)),
            "prune_dangling_after": (
                (prune_dangling_after == "1") if has_maint else bool(prev_cfg.get("prune_dangling_after", False))
            ),
            "docker_prune": (docker_prune == "1") if has_maint else bool(prev_cfg.get("docker_prune", True)),
            "docker_prune_all": (
                (docker_prune_all == "1") if has_maint else bool(prev_cfg.get("docker_prune_all", False))
            ),
            "docker_prune_volumes": (
                (docker_prune_volumes == "1") if has_maint else bool(prev_cfg.get("docker_prune_volumes", False))
            ),
            "kernel_cleanup": (kernel_cleanup == "1") if has_maint else bool(prev_cfg.get("kernel_cleanup", True)),
            "journal_vacuum": (journal_vacuum == "1") if has_maint else bool(prev_cfg.get("journal_vacuum", True)),
            "rescan_after": True,
        }
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/jobs?err={quote_plus(f'Could not update template: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="job_template_updated", target=tpl.name)
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Template {name.strip()} updated.')}", status_code=303)


@router.post("/jobs/templates/{template_id}/preview")
async def preview_job_template(
    request: Request,
    template_id: str,
    csrf_token: str = Form(...),
    network_id: str = Form(""),
    tag: str = Form(""),
):
    """Pre-flight Dry-Run preview returning exact resolved targets, credentials, snapshots & chain steps."""
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        tpl = await session.get(JobTemplate, template_id)
        if not tpl:
            return JSONResponse({"error": "Template not found"}, status_code=404)
        selector: dict = {}
        if network_id:
            selector["network_ids"] = [network_id]
        if tag.strip():
            selector["tags"] = [tag.strip()]
        preview = await rt.orchestrator.preview_run(
            job_type=tpl.job_type,
            target_selector=selector,
            os_filter=tpl.os_filter,
            config=tpl.config or {},
            snapshot_before_run=tpl.snapshot_before_run,
        )
        preview["template_name"] = tpl.name
        preview["rollout_strategy"] = tpl.rollout_strategy
        return JSONResponse(preview)


@router.post("/jobs/templates/{template_id}/run")
async def run_job_template(
    request: Request,
    template_id: str,
    csrf_token: str = Form(...),
    host_ids: list[str] = Form(default=[]),
    network_id: str = Form(""),
    tag: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    selector: dict = {}
    if host_ids:
        selector["host_ids"] = host_ids
    if network_id:
        selector["network_ids"] = [network_id]
    if tag.strip():
        selector["tags"] = [tag.strip()]

    try:
        run_id = await rt.orchestrator.start_from_template(template_id, target_selector=selector, triggered_by=auth)
        return RedirectResponse(url=f"/runs/{run_id}", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/jobs?err={quote_plus(str(exc))}", status_code=303)


@router.post("/jobs/templates/{template_id}/delete")
async def delete_job_template(request: Request, template_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(JobTemplate, template_id)
        if row:
            await session.delete(row)
            await session.commit()
    return RedirectResponse(url=f"/jobs?ok={quote_plus('Template deleted.')}", status_code=303)


@router.post("/jobs/adhoc")
async def run_adhoc_job(
    request: Request,
    csrf_token: str = Form(...),
    host_ids: list[str] = Form(default=[]),
    job_type: str = Form("script"),
    script: str = Form(""),
    rollout_strategy: str = Form("parallel"),
    snapshot_before_run: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    if not host_ids:
        return RedirectResponse(url=f"/jobs?err={quote_plus('Select at least one target host.')}", status_code=303)
    try:
        run_id = await rt.orchestrator.create_and_start_run(
            host_ids=host_ids,
            job_type=job_type,
            job_name=f"Ad-hoc {job_type}",
            config={"script": script, "uso_refresh": True},
            triggered_by=auth,
            rollout_strategy=rollout_strategy,
            snapshot_before_run=snapshot_before_run == "1",
        )
    except ValueError as exc:
        return RedirectResponse(url=f"/jobs?err={quote_plus(str(exc))}", status_code=303)
    return RedirectResponse(url=f"/runs/{run_id}", status_code=303)


@router.post("/vault/upload")
async def upload_artifact(
    request: Request,
    csrf_token: str = Form(...),
    file: UploadFile = File(...),
    name: str = Form(""),
    version_tag: str = Form(""),
    notes: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    raw_name = (file.filename or "").replace("\\", "/").split("/")[-1].strip()
    if not raw_name or raw_name in (".", "..") or raw_name.startswith("."):
        return RedirectResponse(url=f"/jobs?err={quote_plus('Invalid artifact filename.')}", status_code=303)

    rt.settings.vault_dir.mkdir(parents=True, exist_ok=True)
    max_bytes = 512 * 1024 * 1024  # 512 MB cap
    tmp_path = rt.settings.vault_dir / f".upload-{secrets.token_hex(8)}.tmp"
    hasher = hashlib.sha256()
    total_size = 0
    try:
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > max_bytes:
                    raise ValueError("Artifact exceeds 512 MB upload limit.")
                hasher.update(chunk)
                out.write(chunk)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        return RedirectResponse(url=f"/jobs?err={quote_plus(f'Upload failed: {exc}')}", status_code=303)

    sha = hasher.hexdigest()
    async with rt.session_factory() as session:
        existing_same_sha = (
            await session.execute(select(Artifact).where(Artifact.sha256 == sha).limit(1))
        ).scalar_one_or_none()
        if existing_same_sha:
            tmp_path.unlink(missing_ok=True)
            return RedirectResponse(
                url=f"/jobs?ok={quote_plus(f'Identical artifact already in vault as {existing_same_sha.filename} (SHA-256 match).')}#jobs-vault",
                status_code=303,
            )

        dest = rt.settings.vault_dir / raw_name
        if dest.exists():
            stem = Path(raw_name).stem
            suffix = Path(raw_name).suffix
            candidate_name = f"{stem}-{sha[:8]}{suffix}"
            candidate = rt.settings.vault_dir / candidate_name
            counter = 1
            while candidate.exists():
                candidate_name = f"{stem}-{sha[:8]}-{counter}{suffix}"
                candidate = rt.settings.vault_dir / candidate_name
                counter += 1
            raw_name = candidate_name
            dest = candidate

        art_name = name.strip() or dest.stem
        name_dup = (
            await session.execute(select(Artifact.id).where(Artifact.name == art_name).limit(1))
        ).scalar_one_or_none()
        if name_dup:
            art_name = f"{art_name}-{sha[:8]}"

        tmp_path.replace(dest)
        created_dest = True
        session.add(
            Artifact(
                name=art_name,
                filename=raw_name,
                rel_path=raw_name,
                sha256=sha,
                size_bytes=total_size,
                kind=infer_artifact_kind(raw_name),
                version_tag=version_tag.strip() or infer_version_tag(raw_name),
                notes=notes.strip(),
            )
        )
        try:
            await session.commit()
        except Exception:
            await session.rollback()
            if created_dest:
                dest.unlink(missing_ok=True)
            return RedirectResponse(
                url=f"/jobs?err={quote_plus('Could not save artifact (duplicate name or filename already exists in vault).')}#jobs-vault",
                status_code=303,
            )
        await record_audit(session, actor=auth, action="artifact_uploaded", target=art_name, summary=f"sha256={sha[:12]}")
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Artifact {raw_name} staged in vault.')}#jobs-vault", status_code=303)


@router.post("/vault/reindex")
async def reindex_vault(request: Request, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        added = await index_vault_directory(session, rt.settings.vault_dir)
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Vault indexed: {added} new artifact(s) discovered.')}", status_code=303)


@router.post("/vault/{artifact_id}/delete")
async def delete_artifact(request: Request, artifact_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        art = await session.get(Artifact, artifact_id)
        if art:
            try:
                await session.delete(art)
                await session.commit()
            except Exception:
                await session.rollback()
                return RedirectResponse(
                    url=f"/jobs?err={quote_plus('Artifact is still referenced by a Patch Chain step. Remove the chain step first.')}",
                    status_code=303,
                )
    return RedirectResponse(url=f"/jobs?ok={quote_plus('Artifact removed from index.')}", status_code=303)


@router.post("/chains/create")
async def create_patch_chain(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    probe_slug: str = Form("qbd"),
    description: str = Form(""),
    stop_services: str = Form(""),
    check_active_users: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        session.add(
            PatchChain(
                name=name.strip(),
                probe_slug=probe_slug.strip() or "qbd",
                description=description.strip(),
                pre_hooks={"stop_services": stop_services == "1", "check_active_users": check_active_users == "1"},
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/jobs?err={quote_plus(f'Could not create chain: {exc}')}", status_code=303)
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Patch chain {name.strip()} created.')}", status_code=303)


@router.post("/chains/{chain_id}/steps/add")
async def add_chain_step(
    request: Request,
    chain_id: str,
    csrf_token: str = Form(...),
    step_order: int = Form(...),
    target_version: str = Form(...),
    artifact_id: str = Form(...),
    install_args: str = Form("REINSTALL=ALL REINSTALLMODE=omus /qn /norestart"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        session.add(
            PatchChainStep(
                chain_id=chain_id,
                step_order=step_order,
                target_version=target_version.strip(),
                artifact_id=artifact_id,
                install_args=install_args.strip(),
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/jobs?err={quote_plus(f'Could not add step: {exc}')}", status_code=303)
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Added step {target_version.strip()} to chain.')}", status_code=303)


@router.post("/chains/{chain_id}/edit")
async def edit_patch_chain(
    request: Request,
    chain_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    probe_slug: str = Form("qbd"),
    description: str = Form(""),
    stop_services: str = Form(""),
    check_active_users: str = Form(""),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        chain = await session.get(PatchChain, chain_id)
        if not chain:
            return RedirectResponse(url=f"/jobs?err={quote_plus('Chain not found.')}", status_code=303)
        chain.name = name.strip()
        chain.probe_slug = probe_slug.strip() or "qbd"
        chain.description = description.strip()
        chain.pre_hooks = {"stop_services": stop_services == "1", "check_active_users": check_active_users == "1"}
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/jobs?err={quote_plus(f'Could not update chain: {exc}')}", status_code=303)
    return RedirectResponse(url=f"/jobs?ok={quote_plus(f'Patch chain {name.strip()} updated.')}", status_code=303)


@router.post("/chains/{chain_id}/steps/{step_id}/delete")
async def delete_chain_step(request: Request, chain_id: str, step_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        step = await session.get(PatchChainStep, step_id)
        if step and step.chain_id == chain_id:
            await session.delete(step)
            await session.commit()
    return RedirectResponse(url=f"/jobs?ok={quote_plus('Chain step removed.')}", status_code=303)


@router.post("/chains/{chain_id}/delete")
async def delete_chain(request: Request, chain_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(PatchChain, chain_id)
        if row:
            await session.delete(row)
            await session.commit()
    return RedirectResponse(url=f"/jobs?ok={quote_plus('Patch chain deleted.')}", status_code=303)


def _parse_host_run_highlights(job_type: str, res: HostRunResult) -> list[dict[str, str]]:
    """Extract concise structured result badges from Linux/Windows update & reboot logs (#92)."""
    badges: list[dict[str, str]] = []
    out = (res.stdout_log or "") + "\n" + (res.stderr_log or "")
    low = out.lower()

    if job_type == "os_update":
        m_apt = re.search(r"(\d+)\s+upgraded,\s+(\d+)\s+newly installed(?:,\s+(\d+)\s+to remove)?", out)
        if m_apt:
            upg = int(m_apt.group(1))
            new_i = int(m_apt.group(2))
            if upg == 0 and new_i == 0:
                badges.append({"text": "0 packages upgraded (up to date)", "cls": "badge-ok"})
            else:
                parts = []
                if upg:
                    parts.append(f"{upg} upgraded")
                if new_i:
                    parts.append(f"{new_i} installed")
                badges.append({"text": ", ".join(parts), "cls": "badge-info"})
        elif "nothing to do" in low or "no packages marked for update" in low:
            badges.append({"text": "Up to date (0 packages)", "cls": "badge-ok"})
        elif "no pending windows updates" in low or "0 update(s) found" in low:
            badges.append({"text": "Up to date (0 Windows updates)", "cls": "badge-ok"})
        else:
            m_wu = re.search(r"installed\s+(\d+)\s+(?:windows\s+)?update", low)
            if m_wu:
                n = int(m_wu.group(1))
                badges.append({"text": f"{n} Windows update(s) installed", "cls": "badge-info" if n > 0 else "badge-ok"})

    if res.rebooted or "lux_reboot_initiated=true" in low:
        badges.append({"text": "Rebooted", "cls": "badge-warn"})
    elif "reboot required" in low or "restart required" in low or "pending reboot" in low:
        badges.append({"text": "Reboot required", "cls": "badge-danger"})

    if res.status == "pending_approval":
        badges.append({"text": "Awaiting remote approval", "cls": "badge-info"})

    return badges


@router.get("/runs/{run_id}")
async def run_detail_page(request: Request, run_id: str):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        run = (
            await session.execute(
                select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
            )
        ).scalar_one_or_none()
        if not run:
            raise HTTPException(status_code=404, detail="Job run not found.")
        host_durations = {r.id: _format_duration(r.started_at, r.finished_at) for r in run.results}
        host_highlights = {r.id: _parse_host_run_highlights(run.job_type, r) for r in run.results}
        run_duration = _format_duration(run.started_at, run.finished_at)
        started_epoch = 0
        if run.started_at:
            dt = run.started_at if run.started_at.tzinfo else run.started_at.replace(tzinfo=UTC)
            started_epoch = int(dt.timestamp())
        return await render_page(
            request,
            session,
            "run_detail.html",
            {
                "run": run,
                "host_durations": host_durations,
                "host_highlights": host_highlights,
                "run_duration": run_duration,
                "run_started_epoch": started_epoch,
            },
            active_nav="jobs",
            username=auth,
        )


@router.get("/runs/{run_id}/stream")
async def run_sse_stream(request: Request, run_id: str):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        raise HTTPException(status_code=401, detail="Authentication required.")
    rt = get_runtime(request)
    return StreamingResponse(rt.orchestrator.subscribe(run_id), media_type="text/event-stream")


@router.post("/runs/{run_id}/canary/approve")
async def approve_canary_run(request: Request, run_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    if not get_runtime(request).orchestrator.approve_canary(run_id):
        return RedirectResponse(
            url=f"/runs/{run_id}?err={quote_plus('No active canary gate waiting for this run.')}",
            status_code=303,
        )
    return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus('Canary approved; rolling remaining hosts.')}", status_code=303)


@router.post("/runs/{run_id}/canary/cancel")
async def cancel_canary_run(request: Request, run_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    if not get_runtime(request).orchestrator.cancel_canary(run_id):
        return RedirectResponse(
            url=f"/runs/{run_id}?err={quote_plus('No active canary gate waiting for this run.')}",
            status_code=303,
        )
    return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus('Rollout halted at canary gate.')}", status_code=303)


@router.post("/runs/{run_id}/cancel")
async def cancel_running_job(request: Request, run_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    ok = await rt.orchestrator.cancel_run(run_id)
    if not ok:
        return RedirectResponse(
            url=f"/runs/{run_id}?err={quote_plus('Run is already finished or cannot be cancelled.')}",
            status_code=303,
        )
    async with rt.session_factory() as session:
        await record_audit(session, actor=auth, action="run_cancelled", target=run_id[:8])
    return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus('Cancellation requested for active run.')}", status_code=303)


@router.post("/runs/{run_id}/retry-failed")
async def retry_failed_hosts(request: Request, run_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        run = (
            await session.execute(
                select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
            )
        ).scalar_one_or_none()
        if not run:
            return RedirectResponse(url=f"/jobs?tab=runs&err={quote_plus('Job run not found.')}#jobs-runs", status_code=303)
        failed_ids = list(dict.fromkeys(r.host_id for r in run.results if r.status == "failed" and r.host_id))
        if not failed_ids:
            return RedirectResponse(url=f"/runs/{run_id}?ok={quote_plus('No failed hosts to retry.')}", status_code=303)
        snap = dict(run.config_snapshot or {})
        try:
            new_id = await rt.orchestrator.create_and_start_run(
                host_ids=failed_ids,
                job_type=run.job_type,
                job_name=f"{run.job_name} (Retry Failed)",
                config=snap,
                rollout_strategy=run.rollout_strategy,
                max_concurrency=int(snap.get("max_concurrency", 4)),
                snapshot_before_run=bool(snap.get("snapshot_before_run", False)),
                snapshot_retention=int(snap.get("snapshot_retention", 2)),
                triggered_by=auth,
                job_template_id=run.job_template_id,
            )
        except ValueError as exc:
            return RedirectResponse(url=f"/runs/{run_id}?err={quote_plus(str(exc))}", status_code=303)
        await record_audit(session, actor=auth, action="run_retry_failed", target=run.id[:8], summary=f"{len(failed_ids)} host(s)")
    return RedirectResponse(url=f"/runs/{new_id}", status_code=303)


@router.post("/runs/{run_id}/rerun")
async def rerun_job(request: Request, run_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        run = (
            await session.execute(
                select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
            )
        ).scalar_one_or_none()
        if not run:
            return RedirectResponse(url=f"/jobs?tab=runs&err={quote_plus('Job run not found.')}#jobs-runs", status_code=303)
        host_ids = list(dict.fromkeys(r.host_id for r in run.results if r.host_id))
        if not host_ids:
            return RedirectResponse(url=f"/runs/{run_id}?err={quote_plus('Original target hosts no longer exist.')}", status_code=303)
        snap = dict(run.config_snapshot or {})
        try:
            new_id = await rt.orchestrator.create_and_start_run(
                host_ids=host_ids,
                job_type=run.job_type,
                job_name=run.job_name,
                config=snap,
                rollout_strategy=run.rollout_strategy,
                max_concurrency=int(snap.get("max_concurrency", 4)),
                snapshot_before_run=bool(snap.get("snapshot_before_run", False)),
                snapshot_retention=int(snap.get("snapshot_retention", 2)),
                triggered_by=auth,
                job_template_id=run.job_template_id,
            )
        except ValueError as exc:
            return RedirectResponse(url=f"/runs/{run_id}?err={quote_plus(str(exc))}", status_code=303)
        await record_audit(session, actor=auth, action="run_rerun", target=run.id[:8], summary=f"{len(host_ids)} host(s)")
    return RedirectResponse(url=f"/runs/{new_id}", status_code=303)


@router.get("/runs/{run_id}/transcript.txt")
async def download_run_transcript(request: Request, run_id: str):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        run = (
            await session.execute(
                select(JobRun).options(selectinload(JobRun.results)).where(JobRun.id == run_id)
            )
        ).scalar_one_or_none()
        if not run:
            raise HTTPException(status_code=404, detail="Job run not found.")
        lines = [
            f"Job: {run.job_name} ({run.job_type}) | Run ID: {run.id}",
            f"Status: {run.status} | Triggered by: {run.triggered_by}",
            f"Started: {run.started_at} | Finished: {run.finished_at}",
            "=" * 72,
        ]
        for r in run.results:
            lines.append(
                f"\n--- Host: {r.hostname} | Transport: {r.transport_used} | Status: {r.status} "
                f"| Exit: {r.exit_code} | Credential: {r.credential_used} | Snapshot: {r.snapshot_name or 'none'} ---"
            )
            if r.stdout_log:
                lines.append(r.stdout_log.rstrip())
            if r.stderr_log:
                lines.append("[STDERR]\n" + r.stderr_log.rstrip())
        return PlainTextResponse(
            "\n".join(lines),
            headers={"Content-Disposition": f"attachment; filename=run-{run_id[:8]}.txt"},
        )


@router.get("/schedules")
async def schedules_page(request: Request):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        schedules = (
            await session.execute(select(Schedule).options(selectinload(Schedule.job_template)).order_by(Schedule.name))
        ).scalars().all()
        templates_list = (await session.execute(select(JobTemplate).order_by(JobTemplate.name))).scalars().all()
        networks = (await session.execute(select(Network).order_by(Network.name))).scalars().all()
        return await render_page(
            request,
            session,
            "schedules.html",
            {
                "schedules": schedules,
                "job_templates": templates_list,
                "networks": networks,
                "default_tz": rt.settings.default_timezone,
            },
            active_nav="schedules",
            username=auth,
        )


@router.post("/schedules/create")
async def create_schedule(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    job_template_id: str = Form(...),
    cron_expr: str = Form(...),
    timezone: str = Form("UTC"),
    network_id: str = Form(""),
    tag: str = Form(""),
    os_family: str = Form("any"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)

    try:
        next_at = compute_next_run(cron_expr.strip(), timezone.strip() or "UTC")
    except Exception as exc:
        return RedirectResponse(url=f"/schedules?err={quote_plus(f'Invalid cron expression: {exc}')}", status_code=303)

    selector: dict = {}
    if network_id:
        selector["network_ids"] = [network_id]
    if tag.strip():
        selector["tags"] = [tag.strip()]
    if os_family in ("windows", "linux"):
        selector["os_family"] = os_family

    async with rt.session_factory() as session:
        session.add(
            Schedule(
                name=name.strip(),
                job_template_id=job_template_id,
                target_selector=selector,
                cron_expr=cron_expr.strip(),
                timezone=timezone.strip() or "UTC",
                is_enabled=True,
                next_run_at=next_at,
            )
        )
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/schedules?err={quote_plus(f'Could not create schedule: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="schedule_created", target=name.strip())
    return RedirectResponse(url=f"/schedules?ok={quote_plus(f'Schedule {name.strip()} created.')}", status_code=303)


@router.post("/schedules/{schedule_id}/edit")
async def edit_schedule(
    request: Request,
    schedule_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    job_template_id: str = Form(...),
    cron_expr: str = Form(...),
    timezone: str = Form("UTC"),
    network_id: str = Form(""),
    tag: str = Form(""),
    os_family: str = Form("any"),
):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    try:
        next_at = compute_next_run(cron_expr.strip(), timezone.strip() or "UTC")
    except Exception as exc:
        return RedirectResponse(url=f"/schedules?err={quote_plus(f'Invalid cron expression: {exc}')}", status_code=303)
    selector: dict = {}
    if network_id:
        selector["network_ids"] = [network_id]
    if tag.strip():
        selector["tags"] = [tag.strip()]
    if os_family in ("windows", "linux"):
        selector["os_family"] = os_family
    async with rt.session_factory() as session:
        row = await session.get(Schedule, schedule_id)
        if not row:
            return RedirectResponse(url=f"/schedules?err={quote_plus('Schedule not found.')}", status_code=303)
        row.name = name.strip()
        row.job_template_id = job_template_id
        row.cron_expr = cron_expr.strip()
        row.timezone = timezone.strip() or "UTC"
        row.target_selector = selector
        row.next_run_at = next_at
        try:
            await session.commit()
        except Exception as exc:
            await session.rollback()
            return RedirectResponse(url=f"/schedules?err={quote_plus(f'Could not update schedule: {exc}')}", status_code=303)
        await record_audit(session, actor=auth, action="schedule_updated", target=row.name)
    return RedirectResponse(url=f"/schedules?ok={quote_plus(f'Schedule {name.strip()} updated.')}", status_code=303)


@router.post("/schedules/{schedule_id}/run-now")
async def run_schedule_now(request: Request, schedule_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(Schedule, schedule_id)
        if not row:
            return RedirectResponse(url=f"/schedules?err={quote_plus('Schedule not found.')}", status_code=303)
        try:
            run_id = await rt.orchestrator.start_from_template(
                row.job_template_id,
                target_selector=dict(row.target_selector or {}),
                triggered_by=f"{auth} (schedule:{row.name})",
            )
        except Exception as exc:
            return RedirectResponse(url=f"/schedules?err={quote_plus(str(exc))}", status_code=303)
        row.last_run_at = datetime.now(UTC)
        await session.commit()
        await record_audit(session, actor=auth, action="schedule_run_now", target=row.name)
    return RedirectResponse(url=f"/runs/{run_id}", status_code=303)


@router.post("/schedules/{schedule_id}/toggle")
async def toggle_schedule(request: Request, schedule_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(Schedule, schedule_id)
        if row:
            row.is_enabled = not row.is_enabled
            if row.is_enabled:
                row.next_run_at = compute_next_run(row.cron_expr, row.timezone)
            await session.commit()
    return RedirectResponse(url="/schedules", status_code=303)


@router.post("/schedules/{schedule_id}/delete")
async def delete_schedule(request: Request, schedule_id: str, csrf_token: str = Form(...)):
    auth = require_admin_or_redirect(request)
    if isinstance(auth, RedirectResponse):
        return auth
    require_role(request, ("admin", "operator"))
    require_csrf(request, csrf_token, auth)
    rt = get_runtime(request)
    async with rt.session_factory() as session:
        row = await session.get(Schedule, schedule_id)
        if row:
            await session.delete(row)
            await session.commit()
    return RedirectResponse(url=f"/schedules?ok={quote_plus('Schedule deleted.')}", status_code=303)
