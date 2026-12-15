"""Maintenance runners: Docker Compose/Dockge stack updates and hardened Linux cleanup."""

from __future__ import annotations

import re

SAFE_STACK_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_SAFE_JOURNAL_SIZE_RE = re.compile(r"^[0-9]{1,6}[KMGTkmgt]?$")
_SAFE_JOURNAL_AGE_RE = re.compile(r"^[0-9]{1,5}[smhdwMy]$")


def build_docker_update_script(
    *,
    stack_name: str = "",
    skip_self_lux: bool = True,
    ignore_buildable: bool = True,
    remove_orphans: bool = True,
    prune_dangling_after: bool = False,
    use_sudo: bool = True,
) -> str:
    """Build a POSIX shell script to pull and recreate Docker Compose / Dockge stacks.

    Works on both Python and minimal non-Python Linux hosts by discovering Compose files
    directly via `docker compose ls` and container Compose labels.
    """
    clean_stack = (stack_name or "").strip()
    if clean_stack and not SAFE_STACK_NAME_RE.match(clean_stack):
        raise ValueError(f"Invalid Docker stack name: {clean_stack!r}")

    skip_flag = "1" if (skip_self_lux and not clean_stack) else "0"
    ignore_flag = "1" if ignore_buildable else "0"
    orphans_flag = "1" if remove_orphans else "0"
    prune_flag = "1" if prune_dangling_after else "0"
    sudo_flag = "1" if use_sudo else "0"

    return f"""set -u
export PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin"

TARGET_STACK='{clean_stack}'
SKIP_SELF_LUX='{skip_flag}'
IGNORE_BUILDABLE='{ignore_flag}'
REMOVE_ORPHANS='{orphans_flag}'
PRUNE_DANGLING='{prune_flag}'
ALLOW_SUDO='{sudo_flag}'

if ! command -v docker >/dev/null 2>&1; then
    if [ -n "$TARGET_STACK" ]; then
        echo "[lux] ERROR: Docker is not installed on this host." >&2
        exit 1
    fi
    echo "[lux] Docker is not installed on this host; skipping stack updates."
    exit 0
fi

if docker ps -q >/dev/null 2>&1; then
    DOCKER_CMD="docker"
elif [ "$ALLOW_SUDO" = "1" ] && [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n docker ps -q >/dev/null 2>&1; then
    DOCKER_CMD="sudo -n docker"
else
    echo "[lux] ERROR: Unable to access Docker daemon (add scan user to docker group or configure passwordless sudo)." >&2
    exit 1
fi

if ! $DOCKER_CMD compose version >/dev/null 2>&1; then
    echo "[lux] ERROR: Docker Compose v2 plugin ('docker compose') is not installed." >&2
    exit 1
fi

PULL_ARGS=""
if [ "$IGNORE_BUILDABLE" = "1" ]; then
    if $DOCKER_CMD compose pull --help 2>&1 | grep -q -- '--ignore-buildable'; then
        PULL_ARGS="--ignore-buildable"
    fi
fi
UP_ARGS="-d"
if [ "$REMOVE_ORPHANS" = "1" ]; then
    UP_ARGS="-d --remove-orphans"
fi

is_lux_stack() {{
    _st="$1"
    if [ "$_st" = "lux" ]; then
        return 0
    fi
    $DOCKER_CMD ps -a --filter "label=com.docker.compose.project=$_st" --format '{{{{.Names}}}}|{{{{.Image}}}}' 2>/dev/null \\
        | grep -qiE '(^lux\\||hutchins79/lux)'
}}

# Collect Compose stacks as "name|config_files|working_dir" without requiring python3 or jq
STACK_TMP=$(mktemp /tmp/lux-stacks.XXXXXX 2>/dev/null || echo "/tmp/lux-stacks.$$")
DEDUP_TMP=$(mktemp /tmp/lux-dedup.XXXXXX 2>/dev/null || echo "/tmp/lux-dedup.$$")
trap 'rm -f "$STACK_TMP" "$DEDUP_TMP"' EXIT HUP INT TERM

: > "$STACK_TMP"
: > "$DEDUP_TMP"

# Primary source: docker compose ls --all (catches stopped stacks too)
# Note: docker compose ls --format only accepts 'json' or 'table' (not custom Go templates).
if command -v python3 >/dev/null 2>&1; then
    $DOCKER_CMD compose ls --all --format json 2>/dev/null | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("Name"):
                print(f"{{item.get(\"Name\", \"\")}}|{{item.get(\"ConfigFiles\", \"\")}}|")
except Exception:
    pass
' >> "$STACK_TMP" 2>/dev/null || true
else
    $DOCKER_CMD compose ls --all 2>/dev/null | awk 'NR > 1 && $1 != "" {{
        name = $1;
        cfg = "";
        for (i = 3; i <= NF; i++) {{
            if (substr($i, 1, 1) == "/") {{ cfg = $i; break; }}
        }}
        print name "|" cfg "|";
    }}' >> "$STACK_TMP" 2>/dev/null || true
fi

# Secondary source: container labels (fallback for older Compose v2 formatting or POSIX-only hosts)
$DOCKER_CMD ps -a --format '{{{{.Label "com.docker.compose.project"}}}}|{{{{.Label "com.docker.compose.project.config_files"}}}}|{{{{.Label "com.docker.compose.project.working_dir"}}}}' 2>/dev/null \\
    | awk -F'|' '$1 != "" {{ print $0 }}' >> "$STACK_TMP" || true

# Deduplicate by stack name, preferring entries that have ConfigFiles populated
awk -F'|' '
    $1 == "" {{ next }}
    {{
        name = $1; files = $2; wdir = $3;
        if (!(name in seen)) {{
            order[++n] = name;
            seen[name] = 1;
            best_f[name] = files;
            best_d[name] = wdir;
        }} else {{
            if (best_f[name] == "" && files != "") best_f[name] = files;
            if (best_d[name] == "" && wdir != "") best_d[name] = wdir;
        }}
    }}
    END {{
        for (i = 1; i <= n; i++) {{
            nm = order[i];
            print nm "|" best_f[nm] "|" best_d[nm];
        }}
    }}
' "$STACK_TMP" > "$DEDUP_TMP"

if [ ! -s "$DEDUP_TMP" ]; then
    if [ -n "$TARGET_STACK" ]; then
        echo "[lux] ERROR: Stack '$TARGET_STACK' not found on this host." >&2
        exit 1
    fi
    echo "[lux] No Docker Compose / Dockge stacks detected on this host."
    exit 0
fi

UPDATED_COUNT=0
SKIPPED_COUNT=0
FAILED_COUNT=0
FOUND_TARGET=0

update_stack() {{
    _name="$1"
    _files="$2"
    _wdir="$3"

    if [ -n "$TARGET_STACK" ] && [ "$_name" != "$TARGET_STACK" ]; then
        return 0
    fi
    FOUND_TARGET=1

    if [ "$SKIP_SELF_LUX" = "1" ] && is_lux_stack "$_name"; then
        echo "[lux] Skipping Lux's own stack ('$_name') so Lux does not interrupt this run."
        SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
        return 0
    fi

    # Resolve compose file(s)
    _first_file=""
    _valid_files=""
    if [ -n "$_files" ]; then
        _old_ifs="$IFS"
        IFS=','
        set -f
        for _cf in $_files; do
            if [ -f "$_cf" ]; then
                [ -z "$_first_file" ] && _first_file="$_cf"
                if [ -z "$_valid_files" ]; then
                    _valid_files="$_cf"
                else
                    _valid_files="$_valid_files|$_cf"
                fi
            fi
        done
        set +f
        IFS="$_old_ifs"
    fi

    if [ -z "$_first_file" ] && [ -n "$_wdir" ] && [ -d "$_wdir" ]; then
        for _cand in compose.yaml compose.yml docker-compose.yaml docker-compose.yml; do
            if [ -f "$_wdir/$_cand" ]; then
                _first_file="$_wdir/$_cand"
                _valid_files="$_first_file"
                break
            fi
        done
    fi

    if [ -z "$_first_file" ]; then
        echo "[lux] WARN: Skipping stack '$_name' — compose file not found on disk (files='$_files', dir='$_wdir')."
        SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
        return 0
    fi

    _run_dir=$(dirname "$_first_file")
    echo ""
    echo "=== Updating stack: $_name ($_run_dir) ==="

    # Execute in a subshell so cd and positional args stay isolated
    (
        cd "$_run_dir" || exit 1
        set --
        _old_ifs="$IFS"
        IFS='|'
        set -f
        for _cf in $_valid_files; do
            set -- "$@" -f "$_cf"
        done
        set +f
        IFS="$_old_ifs"

        echo "[*] Pulling latest images for '$_name'..."
        $DOCKER_CMD compose --project-name "$_name" "$@" pull $PULL_ARGS || exit $?
        echo "[*] Recreating containers for '$_name'..."
        $DOCKER_CMD compose --project-name "$_name" "$@" up $UP_ARGS || exit $?
    )
    _rc=$?
    if [ "$_rc" -eq 0 ]; then
        echo "[+] Stack '$_name' updated successfully."
        UPDATED_COUNT=$((UPDATED_COUNT + 1))
    else
        echo "[!] ERROR: Stack '$_name' failed with exit code $_rc." >&2
        FAILED_COUNT=$((FAILED_COUNT + 1))
    fi
}}

echo "=== Lux Docker Compose Stack Update ==="
echo "    host: $(hostname)   date: $(date '+%F %T')"
if [ -n "$TARGET_STACK" ]; then
    echo "    target stack: $TARGET_STACK"
else
    echo "    target: ALL stacks (skip_self_lux=$SKIP_SELF_LUX)"
fi

while IFS='|' read -r _r_name _r_files _r_dir; do
    [ -n "$_r_name" ] && update_stack "$_r_name" "$_r_files" "$_r_dir"
done < "$DEDUP_TMP"

if [ -n "$TARGET_STACK" ] && [ "$FOUND_TARGET" -eq 0 ]; then
    echo "[lux] ERROR: Stack '$TARGET_STACK' was not found on this host." >&2
    exit 1
fi

if [ "$PRUNE_DANGLING" = "1" ] && [ "$UPDATED_COUNT" -gt 0 ]; then
    echo ""
    echo "[*] Pruning dangling Docker images..."
    $DOCKER_CMD image prune -f || echo "    WARN: docker image prune rc=$?"
fi

echo ""
echo "=========================================="
echo "       DOCKER STACK UPDATE SUMMARY        "
echo "=========================================="
printf "%-22s : %s\\n" "Stacks Updated" "$UPDATED_COUNT"
printf "%-22s : %s\\n" "Stacks Skipped" "$SKIPPED_COUNT"
printf "%-22s : %s\\n" "Stacks Failed" "$FAILED_COUNT"
echo "=========================================="

if [ "$FAILED_COUNT" -gt 0 ]; then
    exit 1
fi
exit 0
"""


def build_linux_cleanup_script(
    *,
    docker_prune: bool = True,
    docker_prune_all: bool = False,
    docker_prune_volumes: bool = False,
    kernel_cleanup: bool = True,
    journal_vacuum: bool = True,
    journal_max_size: str = "300M",
    journal_max_age: str = "21d",
    use_sudo: bool = True,
) -> str:
    """Build a hardened Linux cleanup script preserving strict Docker & kernel safety guardrails.

    Guardrails:
    - Docker prune defaults to safe dangling/unused cleanup without `-a` (preserves build-from-source
      and stopped-but-configured stack images); `-a` and `docker volume prune -f` are opt-in only.
    - Kernel cleanup keeps the running kernel (`uname -r`) plus the top 2 newest installed kernels
      sorted by version (family-agnostic across linux-image, proxmox-kernel, and pve-kernel),
      triple-guarded so the running kernel can never enter the purge list.
    - Matching kernel headers are purged without duplicating the kernel package itself, kernel
      metapackages are marked manual before `apt-get autoremove --purge -y`, and bootloaders
      (`proxmox-boot-tool` or `update-grub`) are refreshed and verified.
    - Journald logs are vacuumed to bounded size/age and per-step + total reclaimed space is reported.
    """
    j_size = (journal_max_size or "300M").strip()
    if not _SAFE_JOURNAL_SIZE_RE.match(j_size):
        j_size = "300M"
    j_age = (journal_max_age or "21d").strip()
    if not _SAFE_JOURNAL_AGE_RE.match(j_age):
        j_age = "21d"

    do_docker = "1" if docker_prune else "0"
    do_docker_a = "1" if (docker_prune and docker_prune_all) else "0"
    do_docker_vol = "1" if (docker_prune and docker_prune_volumes) else "0"
    do_kernel = "1" if kernel_cleanup else "0"
    do_journal = "1" if journal_vacuum else "0"

    body = f"""#!/bin/bash
# Hardened Linux System, Docker & Kernel Cleanup (Lux Maintenance Runner)
set -u
export PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
export DEBIAN_FRONTEND=noninteractive

if [ "$EUID" -ne 0 ]; then
    echo "Error: Please run this cleanup as root or with passwordless sudo." >&2
    exit 1
fi

DO_DOCKER_PRUNE='{do_docker}'
CLEANUP_DOCKER_A='{do_docker_a}'
CLEANUP_DOCKER_VOLUMES='{do_docker_vol}'
DO_KERNEL_CLEANUP='{do_kernel}'
DO_JOURNAL_VACUUM='{do_journal}'
JOURNAL_MAX_SIZE='{j_size}'
JOURNAL_MAX_AGE='{j_age}'

get_avail_space_kb() {{
    df -Pk / | awk 'NR==2 {{print $4}}'
}}

fmt_space() {{
    local kb="$1"
    if   [ "$kb" -ge 1048576 ]; then awk "BEGIN {{printf \\"%.2f GB\\", $kb/1048576}}"
    elif [ "$kb" -ge 1024 ];    then awk "BEGIN {{printf \\"%.2f MB\\", $kb/1024}}"
    else echo "${{kb}} KB"; fi
}}

DOCKER_PRUNE_A=""
if [ "$CLEANUP_DOCKER_A" = "1" ]; then
    DOCKER_PRUNE_A="-a"
fi

DOCKER_VOL_PRUNE=""
if [ "$CLEANUP_DOCKER_VOLUMES" = "1" ]; then
    DOCKER_VOL_PRUNE="docker volume prune -f"
fi

START_SPACE_KB=$(get_avail_space_kb)
START_KERNEL=$(uname -r)
if command -v apt >/dev/null 2>&1; then
    PENDING=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
else
    PENDING="n/a"
fi
HOSTNAME_=$(hostname)

echo "=== System Cleanup (Hardened) ==="
echo "    host: $HOSTNAME_  date: $(date '+%F %T')"
echo "    running kernel: $START_KERNEL   packages upgradable: $PENDING"
echo "    options: docker=$DO_DOCKER_PRUNE (all=$CLEANUP_DOCKER_A, volumes=$CLEANUP_DOCKER_VOLUMES) kernel=$DO_KERNEL_CLEANUP journal=$DO_JOURNAL_VACUUM"

# ---------------------------------------------------------
# 1. DOCKER CLEANUP (safe posture by default)
# ---------------------------------------------------------
DOCKER_FREED_KB=0
if [ "$DO_DOCKER_PRUNE" = "1" ]; then
    if command -v docker >/dev/null 2>&1; then
        echo "[*] Docker detected. Pruning stopped containers, dangling images, unused networks and build cache..."
        DOCKER_START_KB=$(get_avail_space_kb)
        # Default: no -a so build-from-source and stopped-but-configured stacks retain their images.
        docker system prune $DOCKER_PRUNE_A -f || echo "    WARN: docker system prune rc=$? (surfaced, not silenced)"
        if [ -n "$DOCKER_VOL_PRUNE" ]; then
            $DOCKER_VOL_PRUNE || echo "    WARN: docker volume prune rc=$?"
        fi
        DOCKER_END_KB=$(get_avail_space_kb)
        DOCKER_FREED_KB=$((DOCKER_END_KB - DOCKER_START_KB))
        [ "$DOCKER_FREED_KB" -lt 0 ] && DOCKER_FREED_KB=0
        echo "    -> Space freed: $(fmt_space "$DOCKER_FREED_KB")"
    else
        echo "[*] Docker not installed. Skipping."
    fi
else
    echo "[*] Docker cleanup disabled for this run."
fi

# ---------------------------------------------------------
# 2. KERNEL CLEANUP & UNUSED DEPENDENCIES (running kernel always protected)
# ---------------------------------------------------------
KERNEL_FREED_KB=0
DEPS_FREED_KB=0
if [ "$DO_KERNEL_CLEANUP" = "1" ]; then
    if command -v dpkg-query >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        echo "[*] Identifying Linux kernels..."
        CURRENT_KERNEL=$(uname -r)

        # Metapackages (linux-image-generic, proxmox-kernel-X.Y, pve-kernel-X.Y) and residual-config (rc) packages never enter candidates.
        mapfile -t INSTALLED_KERNELS < <(dpkg-query -W -f='${{Status}}\\t${{Package}}\\n' 2>/dev/null \\
            | awk -F'\\t' '$1 == "install ok installed" {{print $2}}' \\
            | grep -E '^(linux-image(-generic)?-[0-9]+\\.[0-9]+|linux-image-[0-9]+\\.[0-9]+\\.[0-9]+|pve-kernel-[0-9]+\\.[0-9]+\\.[0-9]+|proxmox-kernel-[0-9]+\\.[0-9]+\\.[0-9]+)' \\
            | sort -uV || true)

        # Keep-set = running kernel + top-2 by VERSION (family-agnostic across linux-image/proxmox-kernel/pve-kernel)
        KEEP_LIST=("$CURRENT_KERNEL")
        if [ ${{#INSTALLED_KERNELS[@]}} -gt 0 ]; then
            readarray -t TOP2 < <(printf '%s\\n' "${{INSTALLED_KERNELS[@]}}" \\
                | awk -F'-' '{{v=$0; sub(/^(linux-image-(generic-)?|linux-image-|proxmox-kernel-|pve-kernel-)/, "", v); print v"\\t"$0}}' \\
                | sort -V | tail -2 | cut -f2-)
            for k in "${{TOP2[@]}}"; do KEEP_LIST+=("$k"); done
        fi
        readarray -t KEEP_LIST < <(printf '%s\\n' "${{KEEP_LIST[@]}}" | sort -uV)

        # Guard 1: verify running kernel is in the protected keep-set
        CURRENT_IS_PROTECTED=false
        for k in "${{KEEP_LIST[@]}}"; do
            if [[ "$CURRENT_KERNEL" == *"$k"* ]]; then
                CURRENT_IS_PROTECTED=true
                break
            fi
        done
        if [ "$CURRENT_IS_PROTECTED" != true ]; then
            echo "    FATAL: running kernel '$CURRENT_KERNEL' not found among kept sets — aborting kernel purge." >&2
            exit 2
        fi

        PURGE_LIST=()
        for kernel in "${{INSTALLED_KERNELS[@]}}"; do
            KEEP=false
            for keep_item in "${{KEEP_LIST[@]}}"; do
                if [[ "$kernel" == *"$keep_item"* ]]; then
                    KEEP=true
                    break
                fi
            done
            # Belt-and-braces: never purge the running kernel even if name-matching misses
            [[ "$kernel" == *"$CURRENT_KERNEL"* ]] && KEEP=true

            if [ "$KEEP" = false ]; then
                PURGE_LIST+=("$kernel")
                case "$kernel" in
                    linux-image-*)    H="${{kernel/linux-image/linux-headers}}" ;;
                    proxmox-kernel-*) H="${{kernel/proxmox-kernel/proxmox-headers}}" ;;
                    pve-kernel-*)     H="${{kernel/pve-kernel/pve-headers}}" ;;
                    *)                H="" ;;
                esac
                # No-op transforms must never re-add the kernel package itself
                [ -n "$H" ] && [ "$H" != "$kernel" ] && dpkg -s "$H" >/dev/null 2>&1 && PURGE_LIST+=("$H")
            fi
        done

        # Guard 2: strip any running-kernel reference right before purge
        if [ ${{#PURGE_LIST[@]}} -gt 0 ]; then
            readarray -t PURGE_LIST < <(printf '%s\\n' "${{PURGE_LIST[@]}}" | grep -vF "$CURRENT_KERNEL" || true)
        fi
        if [ ${{#PURGE_LIST[@]}} -gt 0 ]; then
            readarray -t PURGE_LIST < <(printf '%s\\n' "${{PURGE_LIST[@]}}" | sort -u)
            echo "[*] Purging older kernels: ${{PURGE_LIST[*]}}"
            # Guard 3: triple-check running kernel cannot appear in purge list
            for p in "${{PURGE_LIST[@]}}"; do
                if [[ "$p" == *"$CURRENT_KERNEL"* ]]; then
                    echo "    FATAL: running kernel appeared in purge list ('$p') — aborting." >&2
                    exit 2
                fi
            done
            KERNEL_START_KB=$(get_avail_space_kb)
            apt-get purge -y "${{PURGE_LIST[@]}}" || echo "    WARN: kernel purge rc=$?"
            KERNEL_END_KB=$(get_avail_space_kb)
            KERNEL_FREED_KB=$((KERNEL_END_KB - KERNEL_START_KB))
            [ "$KERNEL_FREED_KB" -lt 0 ] && KERNEL_FREED_KB=0
            echo "    -> Space freed: $(fmt_space "$KERNEL_FREED_KB")"
        else
            echo "[*] No older kernels require purging."
        fi

        echo "[*] Removing unused dependencies..."
        DEPS_START_KB=$(get_avail_space_kb)
        # Protect kernel metapackages from autoremove so future kernel upgrades keep working
        for M in $(dpkg-query -W -f='${{Package}}\\n' 2>/dev/null | grep -E '^(linux-image|linux-headers|linux-base|proxmox-kernel|pve-kernel)' | grep -vE '[0-9]+\\.[0-9]+\\.[0-9]+' | sort -u); do
            [ -n "$M" ] && apt-mark manual "$M" >/dev/null 2>&1 || true
        done
        apt-get autoremove --purge -y || echo "    WARN: autoremove rc=$?"
        DEPS_END_KB=$(get_avail_space_kb)
        DEPS_FREED_KB=$((DEPS_END_KB - DEPS_START_KB))
        [ "$DEPS_FREED_KB" -lt 0 ] && DEPS_FREED_KB=0
        echo "    -> Space freed: $(fmt_space "$DEPS_FREED_KB")"

        echo "[*] Updating bootloader..."
        if command -v proxmox-boot-tool >/dev/null 2>&1; then
            proxmox-boot-tool refresh || echo "    WARN: proxmox-boot-tool refresh rc=$?"
            echo "    -- verification (top boot entries) --"
            bootctl list 2>/dev/null | head -6 || proxmox-boot-tool status 2>/dev/null | head -6 || echo "    (bootctl/proxmox-boot-tool status unavailable — verify manually)"
        elif command -v update-grub >/dev/null 2>&1; then
            update-grub 2>&1 | tail -5
        else
            echo "    (no bootloader tool found — manual check recommended if kernels were purged)"
        fi
    else
        echo "[*] dpkg/apt-get not detected on this Linux distribution; skipping APT kernel cleanup."
    fi
else
    echo "[*] Kernel & dependency cleanup disabled for this run."
fi

# ---------------------------------------------------------
# 3. SYSTEMD JOURNAL VACUUM
# ---------------------------------------------------------
JOURNAL_FREED_KB=0
if [ "$DO_JOURNAL_VACUUM" = "1" ]; then
    if command -v journalctl >/dev/null 2>&1; then
        echo "[*] Vacuuming systemd journals (max size=$JOURNAL_MAX_SIZE, max age=$JOURNAL_MAX_AGE)..."
        J_START_KB=$(get_avail_space_kb)
        journalctl --vacuum-size="$JOURNAL_MAX_SIZE" --vacuum-time="$JOURNAL_MAX_AGE" 2>&1 | tail -2 || echo "    WARN: journalctl vacuum rc=$?"
        J_END_KB=$(get_avail_space_kb)
        JOURNAL_FREED_KB=$((J_END_KB - J_START_KB))
        [ "$JOURNAL_FREED_KB" -lt 0 ] && JOURNAL_FREED_KB=0
        echo "    -> Space freed: $(fmt_space "$JOURNAL_FREED_KB")"
    else
        echo "[*] journalctl not available. Skipping."
    fi
else
    echo "[*] Journal vacuum disabled for this run."
fi

# ---------------------------------------------------------
# 4. SUMMARY REPORT
# ---------------------------------------------------------
END_SPACE_KB=$(get_avail_space_kb)
TOTAL_FREED_KB=$((END_SPACE_KB - START_SPACE_KB))
[ "$TOTAL_FREED_KB" -lt 0 ] && TOTAL_FREED_KB=0

echo ""
echo "=========================================="
echo "          CLEANUP SUMMARY REPORT          "
echo "=========================================="
printf "%-25s : %s\\n" "Host" "$HOSTNAME_ ($(date '+%F %T'))"
printf "%-25s : %s\\n" "Kernel (running)" "$START_KERNEL"
printf "%-25s : %s\\n" "Packages upgradable" "$PENDING"
printf "%-25s : %s\\n" "Docker Cleanup" "$(fmt_space "$DOCKER_FREED_KB")"
printf "%-25s : %s\\n" "Kernel Removal" "$(fmt_space "$KERNEL_FREED_KB")"
printf "%-25s : %s\\n" "Unused Dependencies" "$(fmt_space "$DEPS_FREED_KB")"
printf "%-25s : %s\\n" "Journal Vacuum" "$(fmt_space "$JOURNAL_FREED_KB")"
echo "------------------------------------------"
printf "%-25s : %s\\n" "TOTAL SPACE RECLAIMED" "$(fmt_space "$TOTAL_FREED_KB")"
echo "=========================================="
"""

    if use_sudo:
        return (
            "if ! command -v bash >/dev/null 2>&1; then\n"
            '  echo "[lux] ERROR: bash is required for hardened Linux cleanup." >&2\n'
            "  exit 1\n"
            "fi\n"
            'if [ "$(id -u)" -eq 0 ]; then\n'
            "  bash -s <<'LUX_HARDENED_CLEANUP_EOF'\n"
            f"{body}"
            "LUX_HARDENED_CLEANUP_EOF\n"
            "else\n"
            "  sudo -n bash -s <<'LUX_HARDENED_CLEANUP_EOF'\n"
            f"{body}"
            "LUX_HARDENED_CLEANUP_EOF\n"
            "fi\n"
        )
    return (
        "if ! command -v bash >/dev/null 2>&1; then\n"
        '  echo "[lux] ERROR: bash is required for hardened Linux cleanup." >&2\n'
        "  exit 1\n"
        "fi\n"
        "bash -s <<'LUX_HARDENED_CLEANUP_EOF'\n"
        f"{body}"
        "LUX_HARDENED_CLEANUP_EOF\n"
    )
