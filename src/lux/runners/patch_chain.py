"""Durable Artifact Vault management, Ordered Patch Chain planner (e.g. QBD MSPs), and package builders."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.db.models import Artifact, PatchChainStep
from lux.transport.ssh_client import compute_file_sha256

ALLOWED_ARTIFACT_KINDS = {
    ".msp": "msp",
    ".msi": "msi",
    ".exe": "exe",
    ".deb": "deb",
    ".rpm": "rpm",
    ".ps1": "script",
    ".sh": "script",
    ".zip": "archive",
    ".gz": "archive",
    ".tgz": "archive",
}


def infer_artifact_kind(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    return ALLOWED_ARTIFACT_KINDS.get(ext, "package")


def infer_version_tag(filename: str) -> str:
    """Extract release tags like R22 or semantic version strings from artifact filenames."""
    m = re.search(r"(?:^|[_\-\s])(R\d{1,3})(?:[_\-\.\s]|$)", filename, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    m2 = re.search(r"(\d+\.\d+(?:\.\d+)?)", filename)
    return m2.group(1) if m2 else ""


def _version_sort_key(tag: str) -> tuple[int, tuple[int, ...], str]:
    clean = tag.strip().upper()
    m = re.match(r"^R(\d+)$", clean)
    if m:
        return (0, (int(m.group(1)),), clean)
    nums = [int(x) for x in re.findall(r"\d+", clean)]
    if nums:
        return (1, tuple(nums), clean)
    return (2, (), clean)


def compute_missing_chain_steps(
    steps: list[PatchChainStep],
    current_version: str | None,
) -> list[PatchChainStep]:
    """Return only the ordered patch chain steps newer than the host's current version."""
    ordered = sorted(steps, key=lambda s: s.step_order)
    if not current_version or not current_version.strip():
        return ordered

    cur_key = _version_sort_key(current_version)
    pending: list[PatchChainStep] = []
    for step in ordered:
        step_key = _version_sort_key(step.target_version)
        if step_key > cur_key:
            pending.append(step)
    return pending


def build_package_install_command(
    *,
    os_family: str,
    remote_path: str,
    kind: str,
    install_args: str = "",
) -> str:
    """Build a silent installation command for a staged package."""
    if os_family == "windows":
        win_path = remote_path.replace("/", "\\")
        log_path = f"{win_path}.install.log"
        if kind == "msp":
            extra = install_args.strip() or "REINSTALL=ALL REINSTALLMODE=omus /qn /norestart"
            return (
                f"$p = Start-Process -FilePath 'msiexec.exe' "
                f"-ArgumentList '/p \"{win_path}\" {extra} /L*v \"{log_path}\"' -Wait -PassThru; "
                "Write-Output \"msiexec exit code: $($p.ExitCode)\"; "
                "if ($p.ExitCode -notin @(0, 3010, 1641)) { exit $p.ExitCode }; "
                "if ($p.ExitCode -in @(3010, 1641)) { Write-Output 'LUX_REBOOT_REQUIRED=true' }; exit 0"
            )
        if kind == "msi":
            extra = install_args.strip() or "/qn /norestart"
            return (
                f"$p = Start-Process -FilePath 'msiexec.exe' "
                f"-ArgumentList '/i \"{win_path}\" {extra} /L*v \"{log_path}\"' -Wait -PassThru; "
                "Write-Output \"msiexec exit code: $($p.ExitCode)\"; "
                "if ($p.ExitCode -notin @(0, 3010, 1641)) { exit $p.ExitCode }; "
                "if ($p.ExitCode -in @(3010, 1641)) { Write-Output 'LUX_REBOOT_REQUIRED=true' }; exit 0"
            )
        if kind == "script":
            return f"& '{win_path}' {install_args}"
        extra = install_args.strip() or "/S"
        return (
            f"$p = Start-Process -FilePath '{win_path}' -ArgumentList '{extra}' -Wait -PassThru; "
            "Write-Output \"Installer exit code: $($p.ExitCode)\"; "
            "if ($p.ExitCode -notin @(0, 3010)) { exit $p.ExitCode }; exit 0"
        )

    q_path = shlex.quote(remote_path)
    if kind == "deb":
        return f"sudo -n dpkg -i {q_path} || sudo -n apt-get install -f -y"
    if kind == "rpm":
        return f"sudo -n dnf install -y {q_path} || sudo -n rpm -Uvh {q_path}"
    if kind == "script":
        return f"chmod +x {q_path} && {q_path} {install_args}"
    return f"chmod +x {q_path} && {q_path} {install_args}"


def build_qbd_pre_hook_ps1(*, stop_services: bool = True, check_active_users: bool = True) -> str:
    """PowerShell pre-flight hook for QuickBooks Desktop MSP chains."""
    lines = ["$ErrorActionPreference = 'Continue'"]
    if check_active_users:
        lines.append(
            "if (Get-Process -Name 'QBW32','QBW' -ErrorAction SilentlyContinue) { "
            "Write-Error 'Active QuickBooks user session (QBW32) detected; aborting patch chain.'; exit 42 }"
        )
    if stop_services:
        lines.append(
            "Get-Service -Name 'QBCFMonitorService','QBDBMgrN*' -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Status -eq 'Running' } | ForEach-Object { "
            "Write-Output \"Stopping service $($_.Name)...\"; Stop-Service $_.Name -Force -ErrorAction SilentlyContinue }"
        )
    return "\n".join(lines)


def build_qbd_post_hook_ps1() -> str:
    """PowerShell post-flight hook restarting QuickBooks services."""
    return (
        "Get-Service -Name 'QBCFMonitorService','QBDBMgrN*' -ErrorAction SilentlyContinue | "
        "ForEach-Object { Write-Output \"Starting service $($_.Name)...\"; "
        "Start-Service $_.Name -ErrorAction SilentlyContinue }"
    )


async def index_vault_directory(session: AsyncSession, vault_dir: Path) -> int:
    """Scan `/data/vault` for manually dropped/bind-mounted artifacts and index new files."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    existing_paths = set((await session.execute(select(Artifact.rel_path))).scalars().all())
    added = 0
    for path in sorted(vault_dir.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        rel = path.relative_to(vault_dir).as_posix()
        if rel in existing_paths:
            continue
        sha = compute_file_sha256(path)
        name = path.stem
        # Ensure unique artifact name
        suffix = 1
        candidate = name
        while (await session.execute(select(Artifact).where(Artifact.name == candidate))).scalar_one_or_none():
            suffix += 1
            candidate = f"{name}-{suffix}"
        session.add(
            Artifact(
                name=candidate,
                filename=path.name,
                rel_path=rel,
                sha256=sha,
                size_bytes=path.stat().st_size,
                kind=infer_artifact_kind(path.name),
                version_tag=infer_version_tag(path.name),
            )
        )
        added += 1
    if added:
        await session.commit()
    return added
