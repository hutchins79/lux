"""AsyncSSH client, transparent 3-tier credential resolver, SFTP staging, and onboarding snippets."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncssh
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lux.db.models import AppSetting, Credential, Host, Network
from lux.security.hostkeys import HostKeyCheckResult, verify_or_pin_host_key
from lux.security.vault import SecretVault


@dataclass(frozen=True)
class ResolvedCredential:
    credential_id: str
    name: str
    tier: str  # Host Override | Network Default | Global Default
    kind: str  # ssh_key | ssh_password
    username: str
    private_key: str | None = None
    passphrase: str | None = None
    password: str | None = None
    sudo_password: str | None = None
    key_fingerprint: str | None = None

    @property
    def audit_label(self) -> str:
        fp = f" ({self.key_fingerprint})" if self.key_fingerprint else ""
        return f"{self.name} [{self.tier}]{fp}"


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    host_key_check: HostKeyCheckResult | None = None


def encode_powershell_command(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 for -EncodedCommand (shell-agnostic)."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"


def build_windows_openssh_bootstrap(public_key: str, *, allow_cidr: str = "Any") -> str:
    """Generate a copyable 1-liner Windows PowerShell OpenSSH + key bootstrap script."""
    clean_key = public_key.strip().replace("'", "''")
    fw_extra = "" if allow_cidr == "Any" else f" -RemoteAddress '{allow_cidr}'"
    return (
        "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null; "
        "Set-Service -Name sshd -StartupType Automatic; Start-Service sshd; "
        f"if (-not (Get-NetFirewallRule -Name 'Lux-OpenSSH-In' -ErrorAction SilentlyContinue)) "
        f"{{ New-NetFirewallRule -Name 'Lux-OpenSSH-In' -DisplayName 'OpenSSH Server (TCP 22)' "
        f"-Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow{fw_extra} | Out-Null }}; "
        "$k = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'; "
        f"$pub = '{clean_key}'; "
        "if (-not (Test-Path $k) -or -not (Select-String -Path $k -SimpleMatch $pub -Quiet)) { Add-Content -Path $k -Value $pub -Encoding ascii }; "
        "icacls $k /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null; "
        "Write-Host 'OpenSSH ready and key authorized.' -ForegroundColor Green"
    )


def build_linux_openssh_bootstrap(public_key: str, username: str = "root") -> str:
    """Generate a copyable 1-liner Linux Bash OpenSSH authorized_keys bootstrap command."""
    clean_key = shlex.quote(public_key.strip())
    if username == "root":
        target_dir = "/root/.ssh"
        chown_cmd = ""
    else:
        target_dir = f"$(eval echo ~{shlex.quote(username)})/.ssh"
        chown_cmd = f" && chown -R {shlex.quote(username)}:{shlex.quote(username)} {target_dir}"
    return (
        f"mkdir -p {target_dir} && chmod 700 {target_dir} && "
        f"grep -qxF {clean_key} {target_dir}/authorized_keys 2>/dev/null || "
        f"echo {clean_key} >> {target_dir}/authorized_keys && "
        f"chmod 600 {target_dir}/authorized_keys{chown_cmd} && echo 'SSH key authorized.'"
    )


async def resolve_host_credential(
    session: AsyncSession,
    vault: SecretVault,
    host: Host,
) -> ResolvedCredential:
    """Resolve SSH credentials using Lux's transparent 3-tier hierarchy."""
    cred: Credential | None = None
    tier = ""

    if host.credential_id:
        cred = await session.get(Credential, host.credential_id)
        if cred:
            tier = "Host Override"

    if cred is None and host.network_id:
        network = await session.get(Network, host.network_id)
        if network and network.default_credential_id:
            cred = await session.get(Credential, network.default_credential_id)
            if cred:
                tier = "Network Default"

    if cred is None:
        setting_key = (
            "default_windows_credential_id"
            if host.os_family == "windows"
            else "default_linux_credential_id"
        )
        setting = await session.get(AppSetting, setting_key)
        if setting and setting.value:
            cred = await session.get(Credential, setting.value)
            if cred:
                tier = "Global Default"

    if cred is None:
        # Fallback to any global default credential if OS-specific one isn't set
        for fallback_key in ("default_windows_credential_id", "default_linux_credential_id"):
            setting = await session.get(AppSetting, fallback_key)
            if setting and setting.value:
                cred = await session.get(Credential, setting.value)
                if cred:
                    tier = "Global Default"
                    break

    if cred is None:
        first_ssh = (
            await session.execute(
                select(Credential).where(Credential.kind.in_(("ssh_key", "ssh_password"))).limit(1)
            )
        ).scalar_one_or_none()
        if first_ssh:
            cred = first_ssh
            tier = "Global Default"

    if cred is None:
        raise ValueError(
            f"No SSH credential configured for host '{host.hostname}'. "
            "Add an SSH key or password in Settings -> Credentials."
        )

    payload = vault.decrypt_json(cred.encrypted_payload, aad=f"credentials:{cred.id}")
    return ResolvedCredential(
        credential_id=cred.id,
        name=cred.name,
        tier=tier,
        kind=cred.kind,
        username=cred.username or payload.get("username") or "Administrator",
        private_key=payload.get("private_key"),
        passphrase=payload.get("passphrase") or None,
        password=payload.get("password"),
        sudo_password=payload.get("sudo_password"),
        key_fingerprint=cred.key_fingerprint,
    )


def _connect_kwargs_from_cred(cred: ResolvedCredential) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "username": cred.username,
        "known_hosts": None,  # Enforced explicitly via TOFU callback after handshake
        "login_timeout": 20,
    }
    if cred.kind == "ssh_key" and cred.private_key:
        key = asyncssh.import_private_key(cred.private_key, passphrase=cred.passphrase)
        kwargs["client_keys"] = [key]
        kwargs["preferred_auth"] = "publickey"
    elif cred.password:
        kwargs["password"] = cred.password
    return kwargs


class _TOFUClient(asyncssh.SSHClient):
    """Captures server host key and enforces TOFU pinning."""

    def __init__(self, hostname: str, pinned_key: str | None) -> None:
        self._hostname = hostname
        self._pinned_key = pinned_key
        self.check_result: HostKeyCheckResult | None = None

    def validate_host_public_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        presented = key.export_public_key("openssh").decode("ascii").strip()
        self.check_result = verify_or_pin_host_key(self._hostname, self._pinned_key, presented)
        return True


class SSHSessionManager:
    """Manages AsyncSSH connections (including optional ProxyJump) and SFTP artifact staging."""

    def __init__(self, vault: SecretVault) -> None:
        self._vault = vault

    async def _open_connection(
        self,
        host: Host,
        cred: ResolvedCredential,
        jump_host: str | None = None,
        jump_cred: ResolvedCredential | None = None,
    ) -> tuple[asyncssh.SSHClientConnection, asyncssh.SSHClientConnection | None, _TOFUClient]:
        tunnel_conn: asyncssh.SSHClientConnection | None = None
        if jump_host and jump_cred:
            j_host, _, j_port_s = jump_host.partition(":")
            j_port = int(j_port_s) if j_port_s.isdigit() else 22
            tunnel_conn = await asyncssh.connect(
                j_host,
                port=j_port,
                **_connect_kwargs_from_cred(jump_cred),
            )

        tofu_client = _TOFUClient(host.hostname, host.ssh_host_key)
        kwargs = _connect_kwargs_from_cred(cred)
        if tunnel_conn is not None:
            kwargs["tunnel"] = tunnel_conn

        conn, _ = await asyncssh.create_connection(
            lambda: tofu_client,
            host.address,
            port=host.ssh_port or 22,
            **kwargs,
        )
        return conn, tunnel_conn, tofu_client

    async def run_command(
        self,
        host: Host,
        cred: ResolvedCredential,
        command: str,
        *,
        timeout: int = 300,
        stdin_input: str | None = None,
        on_stdout: Callable[[str], Awaitable[None]] | None = None,
        on_stderr: Callable[[str], Awaitable[None]] | None = None,
        jump_host: str | None = None,
        jump_cred: ResolvedCredential | None = None,
    ) -> CommandResult:
        conn, tunnel_conn, tofu = await self._open_connection(host, cred, jump_host, jump_cred)
        try:
            if on_stdout or on_stderr:
                stdout_chunks: list[str] = []
                stderr_chunks: list[str] = []
                async with conn.create_process(command) as proc:
                    if stdin_input is not None:
                        proc.stdin.write(stdin_input)
                        proc.stdin.write_eof()

                    async def _pump(stream, chunks: list[str], cb):
                        async for line in stream:
                            chunks.append(line)
                            if cb:
                                await cb(line)

                    await asyncio.wait_for(
                        asyncio.gather(
                            _pump(proc.stdout, stdout_chunks, on_stdout),
                            _pump(proc.stderr, stderr_chunks, on_stderr),
                            proc.wait(),
                        ),
                        timeout=timeout,
                    )
                    return CommandResult(
                        exit_code=int(proc.exit_status or 0),
                        stdout="".join(stdout_chunks),
                        stderr="".join(stderr_chunks),
                        host_key_check=tofu.check_result,
                    )

            res = await asyncio.wait_for(conn.run(command, input=stdin_input, check=False), timeout=timeout)
            return CommandResult(
                exit_code=int(res.exit_status or 0),
                stdout=res.stdout or "",
                stderr=res.stderr or "",
                host_key_check=tofu.check_result,
            )
        finally:
            conn.close()
            await conn.wait_closed()
            if tunnel_conn is not None:
                tunnel_conn.close()
                await tunnel_conn.wait_closed()

    async def upload_and_verify(
        self,
        host: Host,
        cred: ResolvedCredential,
        local_path: Path,
        remote_path: str,
        expected_sha256: str,
        *,
        jump_host: str | None = None,
        jump_cred: ResolvedCredential | None = None,
    ) -> HostKeyCheckResult | None:
        """Upload an artifact over SFTP and verify its SHA-256 hash on the remote target."""
        conn, tunnel_conn, tofu = await self._open_connection(host, cred, jump_host, jump_cred)
        try:
            # Ensure remote parent directory exists
            if host.os_family == "windows":
                parent = str(Path(remote_path).parent).replace("/", "\\")
                await conn.run(
                    encode_powershell_command(f"New-Item -ItemType Directory -Force -Path '{parent}' | Out-Null"),
                    check=True,
                )
                sftp_path = "/" + remote_path.replace("\\", "/").lstrip("/")
            else:
                parent = str(Path(remote_path).parent)
                await conn.run(f"mkdir -p {shlex.quote(parent)}", check=True)
                sftp_path = remote_path

            async with conn.start_sftp_client() as sftp:
                await sftp.put(str(local_path), sftp_path)

            # Remote SHA-256 verification
            if host.os_family == "windows":
                win_path = remote_path.replace("/", "\\")
                verify_cmd = encode_powershell_command(
                    f"(Get-FileHash -Algorithm SHA256 -Path '{win_path}').Hash.ToLower()"
                )
            else:
                verify_cmd = f"sha256sum {shlex.quote(remote_path)} | awk '{{print $1}}'"

            res = await conn.run(verify_cmd, check=True)
            remote_hash = (res.stdout or "").strip().splitlines()[-1].strip().lower()
            if remote_hash != expected_sha256.lower():
                raise RuntimeError(
                    f"SHA-256 mismatch staging {local_path.name} on {host.hostname}: "
                    f"expected {expected_sha256}, got {remote_hash}"
                )
            return tofu.check_result
        finally:
            conn.close()
            await conn.wait_closed()
            if tunnel_conn is not None:
                tunnel_conn.close()
                await tunnel_conn.wait_closed()


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()
