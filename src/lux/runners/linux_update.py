"""Linux OS update runner supporting apt, dnf, yum, apk, and pacman."""

from __future__ import annotations


def build_linux_update_script(
    *,
    security_only: bool = False,
    reboot_policy: str = "never",  # never | if_required
    use_sudo: bool = True,
) -> str:
    """Return a clean non-interactive POSIX shell script for Linux patching."""
    sudo = "sudo -n " if use_sudo else ""
    sec_flag = "1" if security_only else "0"
    reb_flag = "1" if reboot_policy == "if_required" else "0"

    return f"""
set -eu
SUDO="{sudo}"
if [ "$(id -u)" -eq 0 ]; then SUDO=""; fi

echo "[lux] Starting Linux update run (security_only={sec_flag}, reboot_policy={reboot_policy})"
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -qq
    if [ "{sec_flag}" = "1" ] && command -v unattended-upgrade >/dev/null 2>&1; then
        $SUDO unattended-upgrade -v
    else
        $SUDO apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade
    fi
elif command -v dnf >/dev/null 2>&1; then
    if [ "{sec_flag}" = "1" ]; then
        $SUDO dnf -y upgrade --security
    else
        $SUDO dnf -y upgrade
    fi
elif command -v yum >/dev/null 2>&1; then
    if [ "{sec_flag}" = "1" ]; then
        $SUDO yum -y update --security
    else
        $SUDO yum -y update
    fi
elif command -v apk >/dev/null 2>&1; then
    $SUDO apk update
    $SUDO apk upgrade
elif command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Syu --noconfirm
else
    echo "[lux] ERROR: No supported package manager found." >&2
    exit 1
fi

REBOOT_REQ="false"
if [ -f /var/run/reboot-required ]; then
    REBOOT_REQ="true"
elif command -v needs-restarting >/dev/null 2>&1; then
    if ! needs-restarting -r >/dev/null 2>&1; then
        REBOOT_REQ="true"
    fi
fi
echo "LUX_REBOOT_REQUIRED=$REBOOT_REQ"

if [ "$REBOOT_REQ" = "true" ] && [ "{reb_flag}" = "1" ]; then
    echo "[lux] Reboot required and policy permits reboot; scheduling shutdown -r +1..."
    $SUDO shutdown -r +1 "Lux scheduled maintenance reboot" || true
fi
echo "[lux] Linux update run complete."
"""
