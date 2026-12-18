"""AsyncSSH client, transparent 3-tier credential resolver, SFTP staging, and onboarding snippets."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import shlex
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import asyncssh
from sqlalchemy.ext.asyncio import AsyncSession

from lux.db.models import AppSetting, Credential, Host, Network
from lux.security.hostkeys import HostKeyCheckResult, HostKeyMismatchError, verify_or_pin_host_key
from lux.security.vault import SecretVault

_SAFE_LINUX_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}$")


def _ps_quote(value: str) -> str:
    """Safely wrap a string in a PowerShell single-quoted literal."""
    return "'" + value.replace("'", "''") + "'"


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
    jump_host_key_check: HostKeyCheckResult | None = None


_ENCODED_PS_PREFIX = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand "
_MAX_WINDOWS_CMDLINE = 6000


def encode_powershell_command(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 for -EncodedCommand (shell-agnostic)."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"{_ENCODED_PS_PREFIX}{encoded}"


def _decode_encoded_powershell(command: str) -> str | None:
    """Extract the original PowerShell script from an encode_powershell_command() string."""
    if not command.startswith(_ENCODED_PS_PREFIX):
        return None
    b64 = command[len(_ENCODED_PS_PREFIX) :].strip()
    try:
        return base64.b64decode(b64).decode("utf-16-le")
    except Exception:
        return None


def build_windows_openssh_bootstrap(public_key: str, *, allow_cidr: str = "Any") -> str:
    """Generate a copyable 1-liner Windows PowerShell OpenSSH + key bootstrap script."""
    pub_lit = _ps_quote(public_key.strip())
    fw_extra = "" if allow_cidr == "Any" else f" -RemoteAddress {_ps_quote(allow_cidr)}"
    return (
        "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null; "
        "Set-Service -Name sshd -StartupType Automatic; Start-Service sshd; "
        "if (-not (Get-NetFirewallRule -Name 'Lux-OpenSSH-In' -ErrorAction SilentlyContinue)) "
        "{ New-NetFirewallRule -Name 'Lux-OpenSSH-In' -DisplayName 'OpenSSH Server (TCP 22)' "
        f"-Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow{fw_extra} | Out-Null }}; "
        "$k = 'C:\\ProgramData\\ssh\\administrators_authorized_keys'; "
        f"$pub = {pub_lit}; "
        "$lines = New-Object System.Collections.Generic.List[string]; "
        "if (Test-Path $k) { foreach ($ln in [System.IO.File]::ReadAllLines($k)) { if ($ln.Trim()) { $lines.Add($ln.Trim()) } } }; "
        "if (-not $lines.Contains($pub)) { $lines.Add($pub) }; "
        "[System.IO.File]::WriteAllLines($k, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false))); "
        "icacls $k /reset | Out-Null; "
        "icacls $k /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null; "
        "icacls $k /setowner '*S-1-5-32-544' | Out-Null; "
        "Write-Host 'OpenSSH ready and key authorized.' -ForegroundColor Green"
    )


def build_linux_openssh_bootstrap(public_key: str, username: str = "root", *, use_sudo: bool = True) -> str:
    """Generate a copyable 1-liner Linux Bash OpenSSH user + sudoers + authorized_keys bootstrap command (no eval)."""
    clean_pub = public_key.strip()
    raw_user = (username or "root").strip()
    if not _SAFE_LINUX_USER_RE.match(raw_user):
        raw_user = "root"
    q_key = shlex.quote(clean_pub)
    prefix = "sudo " if use_sudo else ""
    if raw_user == "root":
        inner_root = (
            'KEY="$1"; TARGET_DIR=/root/.ssh && mkdir -p "$TARGET_DIR" && chmod 700 "$TARGET_DIR" && '
            '(grep -qxF "$KEY" "$TARGET_DIR/authorized_keys" 2>/dev/null || '
            '{ [ ! -s "$TARGET_DIR/authorized_keys" ] || [ -z "$(tail -c 1 "$TARGET_DIR/authorized_keys")" ] || '
            'printf "\\n" >> "$TARGET_DIR/authorized_keys"; printf "%s\\n" "$KEY" >> "$TARGET_DIR/authorized_keys"; }) && '
            'chmod 600 "$TARGET_DIR/authorized_keys" && echo "SSH key authorized for root."'
        )
        return f"{prefix}sh -c '{inner_root}' _ {q_key}"
    # Pass user & key as positional args ($1, $2) to `sh -c` (zero nested quoting, works with or without sudo,
    # creates user if missing, unlocks key-only SSH login, configures NOPASSWD sudoers, and authorizes key).
    q_user = shlex.quote(raw_user)
    inner = (
        'U="$1"; KEY="$2"; '
        'id -u "$U" >/dev/null 2>&1 || (useradd -m -s /bin/bash "$U" 2>/dev/null || adduser -D "$U"); '
        'usermod -p "*" "$U" 2>/dev/null || true; '
        'USER_HOME=$(getent passwd "$U" | cut -d: -f6); '
        '[ -n "$USER_HOME" ] || { echo "Failed to resolve home for $U" >&2; exit 1; }; '
        'TARGET_DIR="$USER_HOME/.ssh"; '
        'mkdir -p "$TARGET_DIR" && chmod 700 "$TARGET_DIR"; '
        'grep -qxF "$KEY" "$TARGET_DIR/authorized_keys" 2>/dev/null || '
        '{ [ ! -s "$TARGET_DIR/authorized_keys" ] || [ -z "$(tail -c 1 "$TARGET_DIR/authorized_keys")" ] || '
        'printf "\\n" >> "$TARGET_DIR/authorized_keys"; printf "%s\\n" "$KEY" >> "$TARGET_DIR/authorized_keys"; }; '
        'chmod 600 "$TARGET_DIR/authorized_keys" && '
        'UG="$(id -u "$U"):$(id -g "$U")" && '
        'chown "$UG" "$USER_HOME" 2>/dev/null || true; chmod go-w "$USER_HOME" 2>/dev/null || true; '
        'chown -R "$UG" "$TARGET_DIR"; '
        'if ! command -v sudo >/dev/null 2>&1; then '
        'if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq sudo; '
        'elif command -v dnf >/dev/null 2>&1; then dnf install -y -q sudo; '
        'elif command -v apk >/dev/null 2>&1; then apk add --no-cache sudo; fi || true; fi; '
        'if [ -d /etc/sudoers.d ]; then printf "%s ALL=(ALL) NOPASSWD: ALL\\n" "$U" > "/etc/sudoers.d/$U" && chmod 440 "/etc/sudoers.d/$U"; fi; '
        'echo "SSH key and sudoers ready for $U."'
    )
    return f"{prefix}sh -c '{inner}' _ {q_user} {q_key}"


def build_linux_install_sudo_cmd(username: str = "lux-agent") -> str:
    """Generate a copyable root one-liner to install sudo and grant NOPASSWD sudoers (for Proxmox / minimal Debian)."""
    raw_user = (username or "lux-agent").strip()
    if not _SAFE_LINUX_USER_RE.match(raw_user) or raw_user == "root":
        raw_user = "lux-agent"
    q_user = shlex.quote(raw_user)
    inner = (
        'U="$1"; '
        'if ! command -v sudo >/dev/null 2>&1; then '
        'if command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y sudo; '
        'elif command -v dnf >/dev/null 2>&1; then dnf install -y sudo; '
        'elif command -v apk >/dev/null 2>&1; then apk add --no-cache sudo; fi; fi && '
        'mkdir -p /etc/sudoers.d && printf "%s ALL=(ALL) NOPASSWD: ALL\\n" "$U" > "/etc/sudoers.d/$U" && '
        'chmod 440 "/etc/sudoers.d/$U" && echo "sudo ready for $U."'
    )
    return f"sh -c '{inner}' _ {q_user}"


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
        raise ValueError(
            f"No {host.os_family} SSH credential configured for host '{host.hostname}'. "
            "Assign a Host Override, Network Default, or matching OS Global Default in Settings -> Credentials."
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


def _parse_host_port(spec: str, default_port: int = 22) -> tuple[str, int]:
    """Parse host[:port] supporting both IPv4/hostnames and bracketed IPv6 ([::1]:2222)."""
    text = spec.strip()
    if text.startswith("["):
        host_part, _, rest = text[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            return host_part, int(rest[1:])
        return host_part, default_port
    if text.count(":") == 1:
        h, p = text.rsplit(":", 1)
        if p.isdigit():
            return h, int(p)
    return text, default_port


def _connect_kwargs_from_cred(cred: ResolvedCredential, *, use_tofu: bool = True) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "username": cred.username,
        # Empty truthy SSHKnownHosts triggers AsyncSSH's validate_host_public_key() callback!
        "known_hosts": asyncssh.import_known_hosts("") if use_tofu else None,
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
    """Captures server host key and enforces strict TOFU pinning."""

    def __init__(self, hostname: str, pinned_key: str | None) -> None:
        self._hostname = hostname
        self._pinned_key = pinned_key
        self.check_result: HostKeyCheckResult | None = None
        self.mismatch_error: HostKeyMismatchError | None = None

    def validate_host_public_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        presented = key.export_public_key("openssh").decode("ascii").strip()
        try:
            self.check_result = verify_or_pin_host_key(self._hostname, self._pinned_key, presented)
            return True
        except HostKeyMismatchError as exc:
            self.mismatch_error = exc
            return False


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
        jump_host_key: str | None = None,
    ) -> tuple[
        asyncssh.SSHClientConnection,
        asyncssh.SSHClientConnection | None,
        _TOFUClient,
        _TOFUClient | None,
    ]:
        tunnel_conn: asyncssh.SSHClientConnection | None = None
        jump_tofu: _TOFUClient | None = None
        if jump_host and jump_cred:
            j_host, j_port = _parse_host_port(jump_host, 22)
            jump_tofu = _TOFUClient(f"jump:{j_host}", jump_host_key)
            try:
                tunnel_conn, _ = await asyncssh.create_connection(
                    lambda: jump_tofu,
                    j_host,
                    port=j_port,
                    **_connect_kwargs_from_cred(jump_cred, use_tofu=True),
                )
            except asyncssh.HostKeyNotVerifiable:
                if jump_tofu.mismatch_error is not None:
                    raise jump_tofu.mismatch_error from None
                raise

        tofu_client = _TOFUClient(host.hostname, host.ssh_host_key)
        kwargs = _connect_kwargs_from_cred(cred, use_tofu=True)
        if tunnel_conn is not None:
            kwargs["tunnel"] = tunnel_conn

        try:
            conn, _ = await asyncssh.create_connection(
                lambda: tofu_client,
                host.address,
                port=host.ssh_port or 22,
                **kwargs,
            )
            return conn, tunnel_conn, tofu_client, jump_tofu
        except asyncssh.HostKeyNotVerifiable:
            if tunnel_conn is not None:
                tunnel_conn.close()
                await tunnel_conn.wait_closed()
            if tofu_client.mismatch_error is not None:
                raise tofu_client.mismatch_error from None
            raise
        except Exception:
            if tunnel_conn is not None:
                tunnel_conn.close()
                await tunnel_conn.wait_closed()
            raise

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
        jump_host_key: str | None = None,
    ) -> CommandResult:
        conn, tunnel_conn, tofu, jump_tofu = await self._open_connection(
            host, cred, jump_host, jump_cred, jump_host_key
        )
        staged_sftp_path: str | None = None
        wire_command = command
        try:
            # Windows OpenSSH defaults to cmd.exe (8,191-char command line limit).
            # Stage large PowerShell scripts over SFTP into an ACL-locked admin-only directory.
            if host.os_family == "windows" and len(command) > _MAX_WINDOWS_CMDLINE:
                ps_script = _decode_encoded_powershell(command)
                if ps_script is not None:
                    lux_base = r"C:\Program Files\Lux"
                    tmp_dir = r"C:\Program Files\Lux\tmp"
                    win_path = f"{tmp_dir}\\lux-{uuid.uuid4().hex[:12]}.ps1"
                    staged_sftp_path = "/" + win_path.replace("\\", "/")
                    await conn.run(
                        encode_powershell_command(
                            f"$b={_ps_quote(lux_base)}; $d={_ps_quote(tmp_dir)}; "
                            "New-Item -ItemType Directory -Force -Path $d | Out-Null; "
                            "icacls $b /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; "
                            "icacls $b /setowner '*S-1-5-32-544' | Out-Null; "
                            "$o=(Get-Acl $b).GetOwner([System.Security.Principal.SecurityIdentifier]).Value; "
                            "if ($o -notin @('S-1-5-18','S-1-5-32-544')) { throw ('Unsafe staging dir owner: ' + $o) }"
                        ),
                        check=True,
                    )
                    async with conn.start_sftp_client() as sftp:
                        async with sftp.open(staged_sftp_path, "wb") as fh:
                            await fh.write(ps_script.encode("utf-8-sig"))
                    wire_command = (
                        f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{win_path}"'
                    )

            if on_stdout or on_stderr:
                stdout_chunks: list[str] = []
                stderr_chunks: list[str] = []
                async with conn.create_process(wire_command) as proc:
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
                    exit_code = int(proc.exit_status) if proc.exit_status is not None else 1
                    return CommandResult(
                        exit_code=exit_code,
                        stdout="".join(stdout_chunks),
                        stderr="".join(stderr_chunks),
                        host_key_check=tofu.check_result,
                        jump_host_key_check=jump_tofu.check_result if jump_tofu else None,
                    )

            res = await asyncio.wait_for(conn.run(wire_command, input=stdin_input, check=False), timeout=timeout)
            exit_code = int(res.exit_status) if res.exit_status is not None else 1
            return CommandResult(
                exit_code=exit_code,
                stdout=res.stdout or "",
                stderr=res.stderr or "",
                host_key_check=tofu.check_result,
                jump_host_key_check=jump_tofu.check_result if jump_tofu else None,
            )
        finally:
            if staged_sftp_path is not None:
                try:
                    async with conn.start_sftp_client() as sftp:
                        await sftp.remove(staged_sftp_path)
                except Exception:
                    pass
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
        jump_host_key: str | None = None,
    ) -> HostKeyCheckResult | None:
        """Upload an artifact over SFTP and verify its SHA-256 hash on the remote target."""
        conn, tunnel_conn, tofu, _jump_tofu = await self._open_connection(
            host, cred, jump_host, jump_cred, jump_host_key
        )
        try:
            if host.os_family == "windows":
                win_path = remote_path.replace("/", "\\")
                parent = str(PureWindowsPath(win_path).parent)
                await conn.run(
                    encode_powershell_command(
                        f"$p={_ps_quote(parent)}; "
                        "New-Item -ItemType Directory -Force -Path $p | Out-Null; "
                        "icacls $p /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null; "
                        "icacls $p /setowner '*S-1-5-32-544' | Out-Null"
                    ),
                    check=True,
                )
                sftp_path = "/" + win_path.replace("\\", "/").lstrip("/")
            else:
                posix_path = remote_path.replace("\\", "/")
                parent = str(PurePosixPath(posix_path).parent)
                await conn.run(
                    'SUDO="sudo -n "; [ "$(id -u)" -eq 0 ] && SUDO=""; '
                    f"${{SUDO}}mkdir -p /var/lib/lux-agent/stage {shlex.quote(parent)} && "
                    "${SUDO}chmod 711 /var/lib/lux-agent /var/lib/lux-agent/stage && "
                    f'${{SUDO}}chown "$(id -u):$(id -g)" {shlex.quote(parent)} && '
                    f"${{SUDO}}chmod 700 {shlex.quote(parent)}",
                    check=True,
                )
                sftp_path = posix_path

            async with conn.start_sftp_client() as sftp:
                await sftp.put(str(local_path), sftp_path)

            if host.os_family == "windows":
                win_path = remote_path.replace("/", "\\")
                verify_cmd = encode_powershell_command(
                    f"(Get-FileHash -Algorithm SHA256 -Path {_ps_quote(win_path)}).Hash.ToLower()"
                )
            else:
                posix_path = remote_path.replace("\\", "/")
                verify_cmd = f"sha256sum {shlex.quote(posix_path)} | awk '{{print $1}}'"

            res = await conn.run(verify_cmd, check=True)
            lines = (res.stdout or "").strip().splitlines()
            remote_hash = lines[-1].strip().lower() if lines else ""
            if remote_hash != expected_sha256.lower():
                raise RuntimeError(
                    f"SHA-256 mismatch staging {local_path.name} on {host.hostname}: "
                    f"expected {expected_sha256}, got {remote_hash or '<empty>'}"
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
