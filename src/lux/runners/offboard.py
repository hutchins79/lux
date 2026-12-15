"""Client offboarding & removal command builders for Linux and Windows (SSH + Compiled Agent)."""

from __future__ import annotations

import base64
import re
import shlex

_SAFE_USER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")
_SAFE_SVC_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_RESERVED_SERVICE_NAMES = frozenset(
    {
        "ssh",
        "sshd",
        "pam",
        "pam.d",
        "systemd",
        "init",
        "init.d",
        "cron",
        "cron.d",
        "sudoers",
        "sudoers.d",
        "apt",
        "dpkg",
        "network",
        "netplan",
        "ssl",
        "security",
        "default",
        "sysconfig",
        "windows",
        "system32",
        "microsoft",
        "common",
    }
)

PROTECTED_LINUX_USERS = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "nobody",
        "sshd",
        "systemd-network",
        "systemd-resolve",
    }
)
PROTECTED_WINDOWS_USERS = frozenset(
    {
        "administrator",
        "admin",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "system",
        "localservice",
        "networkservice",
    }
)


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def is_protected_user(os_family: str, username: str) -> bool:
    u = (username or "").strip().lower()
    if not u:
        return True
    if os_family == "windows":
        return u in PROTECTED_WINDOWS_USERS
    return u in PROTECTED_LINUX_USERS


def _clean_service_name(service_name: str) -> str:
    s = (service_name or "lux-agent").strip()
    if not _SAFE_SVC_RE.match(s) or s.lower() in _RESERVED_SERVICE_NAMES:
        return "lux-agent"
    return s


def _clean_username(username: str, default: str) -> str:
    u = (username or "").strip()
    if u and _SAFE_USER_RE.match(u):
        return u
    return default


def build_linux_offboard_command(
    *,
    public_key: str = "",
    username: str = "lux-agent",
    service_name: str = "lux-agent",
    remove_ssh_key: bool = True,
    remove_sudoers: bool = False,
    remove_user: bool = False,
    remove_agent: bool = False,
    remove_openssh: bool = False,
    use_sudo: bool = True,
    detached: bool = False,
    non_interactive: bool = False,
) -> str:
    """Build a POSIX sh command to reverse Lux SSH and/or Compiled Agent onboarding on Linux."""
    svc = _clean_service_name(service_name)
    user = _clean_username(username, "lux-agent")
    key = (public_key or "").strip()
    protected = is_protected_user("linux", user)

    do_key = remove_ssh_key and bool(key)
    do_sudoers = remove_sudoers and not protected
    do_user = remove_user and not protected

    steps: list[str] = ['export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"; U="$1"; KEY="$2"; SVC="$3"']

    # Run non-service-stopping steps first so stopping the agent/sshd cannot abort earlier cleanup.
    if do_key:
        steps.append(
            'USER_HOME=$(getent passwd "$U" | cut -d: -f6); '
            'if [ -n "$USER_HOME" ] && [ -f "$USER_HOME/.ssh/authorized_keys" ]; then '
            'AK="$USER_HOME/.ssh/authorized_keys"; TMP="$AK.lux.tmp"; '
            'grep -vxF "$KEY" "$AK" > "$TMP" 2>/dev/null || true; '
            'mv "$TMP" "$AK" && chmod 600 "$AK" && chown "$U:$U" "$AK" 2>/dev/null || true; '
            'echo "[lux] Removed SSH public key for $U."; fi'
        )

    if do_sudoers:
        steps.append(
            'if [ -f "/etc/sudoers.d/$U" ]; then rm -f "/etc/sudoers.d/$U"; '
            'echo "[lux] Removed /etc/sudoers.d/$U."; fi'
        )

    if do_user:
        steps.append(
            'if id -u "$U" >/dev/null 2>&1; then '
            'pkill -u "$U" 2>/dev/null || true; '
            'if command -v userdel >/dev/null 2>&1; then userdel -r "$U" 2>/dev/null || userdel "$U" 2>/dev/null || true; '
            'elif command -v deluser >/dev/null 2>&1; then deluser --remove-home "$U" 2>/dev/null || true; fi; '
            'echo "[lux] Removed local user $U."; fi'
        )

    if remove_openssh:
        steps.append(
            'systemctl disable --now ssh sshd 2>/dev/null || true; '
            'if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get remove -y openssh-server || true; '
            'elif command -v dnf >/dev/null 2>&1; then dnf remove -y openssh-server || true; '
            'elif command -v apk >/dev/null 2>&1; then apk del openssh || true; fi; '
            'echo "[lux] OpenSSH server removed."'
        )

    if remove_agent:
        # Remove files/unit BEFORE stopping the systemd unit so KillMode=control-group cannot abort cleanup.
        steps.append(
            'rm -f "/etc/systemd/system/$SVC.service" "/usr/local/bin/$SVC"; '
            'rm -rf "/etc/$SVC" /var/lib/lux-agent/stage /var/tmp/lux-stage; '
            'systemctl daemon-reload 2>/dev/null || true; '
            'systemctl disable --now "$SVC" 2>/dev/null || true; '
            'echo "[lux] Compiled agent ($SVC) removed."'
        )

    if len(steps) == 1:
        steps.append('echo "[lux] No removal options selected."')
    else:
        steps.append('echo "[lux] Client offboarding complete."')

    inner = "; ".join(steps)
    q_user = shlex.quote(user)
    q_key = shlex.quote(key)
    q_svc = shlex.quote(svc)
    prefix = "sudo " if use_sudo else ""

    if detached:
        # Escape the lux-agent.service cgroup via systemd-run --scope when available so stopping the agent
        # does not SIGTERM the detached offboarding worker mid-execution.
        sudo_run = "sudo -n " if use_sudo else ""
        inner_b64 = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        worker = (
            "sleep 3; CMD=$(printf \"%s\" \"$4\" | base64 -d); sh -c \"$CMD\" _ \"$1\" \"$2\" \"$3\""
        )
        return (
            'export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"\n'
            f'SUDO="{sudo_run}"\n'
            'if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi\n'
            'if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n'
            f"  ${{SUDO}}systemd-run --quiet --no-block --scope sh -c '{worker}' _ {q_user} {q_key} {q_svc} '{inner_b64}' </dev/null >/dev/null 2>&1 &\n"
            "else\n"
            f"  nohup ${{SUDO}}sh -c '{worker}' _ {q_user} {q_key} {q_svc} '{inner_b64}' </dev/null >/dev/null 2>&1 &\n"
            "fi\n"
            'echo "[lux] Detached offboarding scheduled (runs in 3s)..."\n'
            'echo "LUX_OFFBOARD_SCHEDULED=true"\n'
        )

    if non_interactive:
        sudo_run = "sudo -n " if use_sudo else ""
        return (
            'export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"\n'
            f'SUDO="{sudo_run}"\n'
            'if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi\n'
            f"${{SUDO}}sh -c '{inner}' _ {q_user} {q_key} {q_svc}\n"
        )

    return f"{prefix}sh -c '{inner}' _ {q_user} {q_key} {q_svc}"


def build_windows_offboard_command(
    *,
    public_key: str = "",
    username: str = "lux-agent",
    service_name: str = "lux-agent",
    remove_ssh_key: bool = True,
    remove_firewall_rule: bool = False,
    remove_user: bool = False,
    remove_agent: bool = False,
    remove_openssh: bool = False,
    detached: bool = False,
) -> str:
    """Build a PowerShell command to reverse Lux SSH and/or Compiled Agent onboarding on Windows."""
    svc = _clean_service_name(service_name)
    user = _clean_username(username, "lux-agent")
    key = (public_key or "").strip()
    protected = is_protected_user("windows", user)

    do_key = remove_ssh_key and bool(key)
    do_user = remove_user and not protected

    parts: list[str] = ["$ErrorActionPreference='Continue'"]

    if remove_agent:
        svc_lit = _ps_quote(svc)
        parts.append(
            f"$svc={svc_lit}; $dir=Join-Path 'C:\\Program Files' $svc; $bin=Join-Path $dir ($svc + '.exe'); "
            "if (Test-Path $bin) { & $bin uninstall --service-name $svc 2>$null | Out-Null }; "
            "Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue; "
            "sc.exe delete $svc 2>$null | Out-Null; "
            "Start-Sleep -Seconds 1; "
            "Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue; "
            "Remove-Item -LiteralPath (Join-Path 'C:\\ProgramData' $svc) -Recurse -Force -ErrorAction SilentlyContinue; "
            "Remove-Item -LiteralPath 'C:\\Program Files\\Lux' -Recurse -Force -ErrorAction SilentlyContinue; "
            "Remove-Item -LiteralPath 'C:\\ProgramData\\Lux' -Recurse -Force -ErrorAction SilentlyContinue; "
            "Write-Host '[lux] Compiled agent removed.' -ForegroundColor Yellow"
        )

    if do_key:
        pub_lit = _ps_quote(key)
        parts.append(
            "$k='C:\\ProgramData\\ssh\\administrators_authorized_keys'; "
            f"$pub={pub_lit}; "
            "if (Test-Path $k) { "
            "$kept = @([System.IO.File]::ReadAllLines($k) | Where-Object { $_.Trim() -and $_.Trim() -ne $pub }); "
            "[System.IO.File]::WriteAllLines($k, [string[]]$kept, (New-Object System.Text.UTF8Encoding($false))); "
            "Write-Host '[lux] Removed SSH public key from administrators_authorized_keys.' -ForegroundColor Yellow }"
        )

    if remove_firewall_rule:
        parts.append(
            "if (Get-NetFirewallRule -Name 'Lux-OpenSSH-In' -ErrorAction SilentlyContinue) { "
            "Remove-NetFirewallRule -Name 'Lux-OpenSSH-In' -ErrorAction SilentlyContinue; "
            "Write-Host '[lux] Removed firewall rule Lux-OpenSSH-In.' -ForegroundColor Yellow }"
        )

    if do_user:
        user_lit = _ps_quote(user)
        parts.append(
            f"$u={user_lit}; "
            "if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { "
            "Remove-LocalUser -Name $u -ErrorAction SilentlyContinue; "
            "Write-Host ('[lux] Removed local user ' + $u + '.') -ForegroundColor Yellow }"
        )

    if remove_openssh:
        parts.append(
            "Stop-Service -Name sshd -Force -ErrorAction SilentlyContinue; "
            "Set-Service -Name sshd -StartupType Disabled -ErrorAction SilentlyContinue; "
            "Remove-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction SilentlyContinue | Out-Null; "
            "Write-Host '[lux] OpenSSH Server stopped and removed.' -ForegroundColor Yellow"
        )

    if len(parts) == 1:
        parts.append("Write-Host '[lux] No removal options selected.'")
    else:
        parts.append("Write-Host '[lux] Client offboarding complete.' -ForegroundColor Green")

    body = "; ".join(parts)

    if detached:
        delayed = "Start-Sleep -Seconds 3; " + body
        enc = base64.b64encode(delayed.encode("utf-16-le")).decode("ascii")
        return (
            "Write-Output '[lux] Detached Windows offboarding scheduled (runs in 3s)...'\n"
            f"Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{enc}')\n"
            "Write-Output 'LUX_OFFBOARD_SCHEDULED=true'\n"
        )

    return body


def build_agent_uninstall_windows(service_name: str = "lux-agent") -> str:
    """Copyable PowerShell 1-liner to completely uninstall the compiled Windows agent."""
    return build_windows_offboard_command(
        service_name=service_name,
        remove_ssh_key=False,
        remove_agent=True,
    )


def build_agent_uninstall_linux(service_name: str = "lux-agent", *, use_sudo: bool = True) -> str:
    """Copyable Bash 1-liner to completely uninstall the compiled Linux agent."""
    return build_linux_offboard_command(
        service_name=service_name,
        remove_ssh_key=False,
        remove_agent=True,
        use_sudo=use_sudo,
    )
