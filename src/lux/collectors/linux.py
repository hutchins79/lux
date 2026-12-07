"""Linux POSIX/Python-assisted inventory collector returning Lux's canonical JSON schema."""

from __future__ import annotations

LINUX_INVENTORY_SH = r"""
set -eu
if command -v python3 >/dev/null 2>&1; then
python3 - <<'PY'
import json, os, platform, shutil, subprocess

def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=25)
        return r.stdout.strip()
    except Exception:
        return ""

os_rel = {}
if os.path.exists("/etc/os-release"):
    for line in open("/etc/os-release", encoding="utf-8", errors="ignore"):
        if "=" in line:
            k, v = line.strip().split("=", 1)
            os_rel[k] = v.strip('"')

pretty = os_rel.get("PRETTY_NAME") or f"{platform.system()} {platform.release()}"
kernel = platform.release()

uptime_sec = 0
try:
    uptime_sec = int(float(open("/proc/uptime").read().split()[0]))
except Exception:
    pass

ram_total = 0
ram_free = 0
try:
    mem = {}
    for line in open("/proc/meminfo"):
        parts = line.split()
        if len(parts) >= 2:
            mem[parts[0].rstrip(":")] = int(parts[1])
    ram_total = mem.get("MemTotal", 0) // 1024
    ram_free = mem.get("MemAvailable", mem.get("MemFree", 0)) // 1024
except Exception:
    pass

cpu_model = "Unknown"
try:
    for line in open("/proc/cpuinfo"):
        if line.lower().startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
except Exception:
    pass

disks = []
df_out = run("df -PT -B1G -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2")
for line in df_out.splitlines():
    parts = line.split()
    if len(parts) >= 7:
        try:
            disks.append({
                "mount": parts[6],
                "label": parts[1],
                "total_gb": float(parts[2]),
                "free_gb": float(parts[4]),
                "used_pct": int(parts[5].rstrip("%")),
            })
        except Exception:
            pass

reboot_required = os.path.exists("/var/run/reboot-required")
if not reboot_required and shutil.which("needs-restarting"):
    r = subprocess.run(["needs-restarting", "-r"], capture_output=True)
    reboot_required = (r.returncode == 1)

pending = []
if shutil.which("apt"):
    out = run("apt list --upgradable 2>/dev/null | tail -n +2")
    for line in out.splitlines():
        if "/" in line:
            name = line.split("/", 1)[0].strip()
            pending.append({"id": name, "title": line.strip(), "severity": "Normal", "reboot_required": False})
elif shutil.which("dnf"):
    out = run("dnf -q check-update 2>/dev/null || true")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "." in parts[0] and not line.startswith("Last metadata"):
            pending.append({"id": parts[0], "title": f"{parts[0]} {parts[1]}", "severity": "Normal", "reboot_required": False})
elif shutil.which("apk"):
    out = run("apk version -l '<' 2>/dev/null | tail -n +2")
    for line in out.splitlines():
        pkg = line.split()[0] if line.split() else ""
        if pkg:
            pending.append({"id": pkg, "title": line.strip(), "severity": "Normal", "reboot_required": False})

software = []
if shutil.which("dpkg-query"):
    out = run("dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null | head -n 1500")
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            software.append({"name": parts[0], "version": parts[1], "publisher": parts[2] if len(parts) > 2 else "", "install_date": ""})
elif shutil.which("rpm"):
    out = run("rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>/dev/null | head -n 1500")
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            software.append({"name": parts[0], "version": parts[1], "publisher": parts[2] if len(parts) > 2 else "", "install_date": ""})

facts = []
if shutil.which("docker"):
    dver = run("docker --version")
    dcount = run("docker ps -q 2>/dev/null | wc -l")
    facts.append({
        "probe_slug": "docker",
        "summary_badge": f"Docker ({dcount or '0'} up)",
        "status": "ok",
        "data": {"version": dver, "running_containers": int(dcount) if dcount.isdigit() else 0},
    })

payload = {
    "os_family": "linux",
    "hostname": platform.node().split(".")[0],
    "domain_or_workgroup": os_rel.get("ID", "linux"),
    "os_version_summary": f"{pretty} ({kernel})",
    "uptime_seconds": uptime_sec,
    "os_info": {"caption": pretty, "kernel": kernel, "architecture": platform.machine()},
    "hardware_info": {
        "cpu_model": cpu_model,
        "cpu_cores": os.cpu_count() or 0,
        "ram_total_mb": ram_total,
        "ram_free_mb": ram_free,
        "disks": disks,
    },
    "reboot_required": reboot_required,
    "pending_updates": pending,
    "installed_software": software,
    "facts": facts,
}
print(json.dumps(payload, separators=(",", ":")))
PY
else
  HOST=$(hostname -s 2>/dev/null || hostname)
  KERN=$(uname -r)
  printf '{"os_family":"linux","hostname":"%s","domain_or_workgroup":"linux","os_version_summary":"Linux (%s)","uptime_seconds":0,"os_info":{"caption":"Linux","kernel":"%s"},"hardware_info":{"cpu_model":"Unknown","cpu_cores":0,"ram_total_mb":0,"ram_free_mb":0,"disks":[]},"reboot_required":false,"pending_updates":[],"installed_software":[],"facts":[]}\n' "$HOST" "$KERN" "$KERN"
fi
"""
