"""Linux POSIX/Python-assisted inventory collector returning Lux's canonical JSON schema."""

from __future__ import annotations

LINUX_INVENTORY_SH = r"""
set -eu
if command -v python3 >/dev/null 2>&1; then
python3 - <<'PY'
import json, os, platform, shutil, subprocess

os.environ["PATH"] = os.environ.get("PATH", "/usr/bin:/bin") + ":/usr/sbin:/sbin:/usr/local/sbin"

def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=25)
        return r.stdout.strip()
    except Exception:
        return ""

def run_rc(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=25)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)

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
    docker_cmd = "docker"
    rc, ps_out, ps_err = run_rc("docker ps -a --format '{{json .}}'")
    if rc != 0 and shutil.which("sudo"):
        rc2, ps_out2, ps_err2 = run_rc("sudo -n docker ps -a --format '{{json .}}'")
        if rc2 == 0:
            docker_cmd = "sudo -n docker"
            rc, ps_out, ps_err = rc2, ps_out2, ps_err2
    if rc != 0:
        err_low = (ps_err or "").lower()
        if "permission denied" in err_low:
            badge = "Docker (no socket access)"
        elif "cannot connect" in err_low or "is the docker daemon running" in err_low:
            badge = "Docker (daemon down)"
        else:
            badge = "Docker (query error)"
        facts.append({
            "probe_slug": "docker",
            "summary_badge": badge,
            "status": "warning",
            "data": {"version": dver, "running_containers": 0, "total_containers": 0, "error": (ps_err or "docker ps failed")[:240]},
        })
    else:
        containers = []
        stack_map = {}
        running_cnt = 0
        stopped_cnt = 0
        for line in ps_out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                c = json.loads(line)
            except Exception:
                continue
            cname = str(c.get("Names") or "")
            cimg = str(c.get("Image") or "")
            cstate = str(c.get("State") or "").lower()
            cstatus = str(c.get("Status") or "")
            labels_raw = str(c.get("Labels") or "")
            stack_name = ""
            for pair in labels_raw.split(","):
                if pair.startswith("com.docker.compose.project="):
                    stack_name = pair.split("=", 1)[1].strip()
                    break
            is_up = cstate == "running" or cstatus.lower().startswith("up")
            if is_up:
                running_cnt += 1
            else:
                stopped_cnt += 1
            if stack_name:
                st_entry = stack_map.setdefault(stack_name, {"name": stack_name, "running": 0, "total": 0, "status": ""})
                st_entry["total"] += 1
                if is_up:
                    st_entry["running"] += 1
            containers.append({
                "name": cname,
                "image": cimg,
                "state": cstate or ("running" if is_up else "exited"),
                "status": cstatus,
                "stack": stack_name,
            })

        rc_comp, comp_out, _ = run_rc(f"{docker_cmd} compose ls --all --format json")
        if rc_comp == 0 and comp_out:
            try:
                comp_list = json.loads(comp_out)
                if isinstance(comp_list, list):
                    for item in comp_list:
                        if not isinstance(item, dict):
                            continue
                        sname = str(item.get("Name") or "").strip()
                        if not sname:
                            continue
                        st_entry = stack_map.setdefault(sname, {"name": sname, "running": 0, "total": 0, "status": ""})
                        st_entry["status"] = str(item.get("Status") or st_entry["status"])
                        if item.get("ConfigFiles"):
                            st_entry["config_files"] = str(item.get("ConfigFiles"))
            except Exception:
                pass

        stacks = sorted(stack_map.values(), key=lambda x: x["name"].lower())
        for st_entry in stacks:
            if not st_entry["status"]:
                st_entry["status"] = f"running({st_entry['running']})" if st_entry["running"] else "exited"

        dockge_detected = (
            os.path.isdir("/opt/dockge")
            or os.path.isdir("/docker/dockge")
            or any("dockge" in (c["name"] + " " + c["image"] + " " + c["stack"]).lower() for c in containers)
        )
        total_cnt = running_cnt + stopped_cnt
        count_part = f"{running_cnt} up" if stopped_cnt == 0 else f"{running_cnt}/{total_cnt} up"
        stack_part = f" · {len(stacks)} stack{'s' if len(stacks) != 1 else ''}" if stacks else ""
        facts.append({
            "probe_slug": "docker",
            "summary_badge": f"Docker ({count_part}{stack_part})",
            "status": "ok",
            "data": {
                "version": dver,
                "dockge": dockge_detected,
                "running_containers": running_cnt,
                "stopped_containers": stopped_cnt,
                "total_containers": total_cnt,
                "stacks": stacks[:50],
                "containers": containers[:100],
            },
        })

def run_priv(bin_name, args):
    exe = shutil.which(bin_name)
    if not exe:
        return 127, "", f"{bin_name} not found"
    rc, out, err = run_rc(f"{exe} {args}")
    if rc != 0 and hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
        rc2, out2, err2 = run_rc(f"sudo -n {exe} {args}")
        if rc2 == 0 or err2:
            return rc2, out2, err2
    return rc, out, err

if shutil.which("pveversion"):
    pve_ver = run("pveversion 2>/dev/null")
    qm_rc, qm_out, qm_err = run_priv("qm", "list")
    pct_rc, pct_out, pct_err = run_priv("pct", "list")
    if qm_rc != 0 and pct_rc != 0:
        err_msg = (qm_err or pct_err or "Cannot query qm/pct").strip()[:240]
        if "sudo" not in err_msg.lower() and not shutil.which("sudo"):
            err_msg = f"{err_msg} (install sudo or connect as root)"
        facts.append({
            "probe_slug": "proxmox",
            "summary_badge": "PVE (needs root/sudo)",
            "status": "warning",
            "data": {
                "version": pve_ver,
                "running_vms": 0,
                "total_vms": 0,
                "running_lxc": 0,
                "total_lxc": 0,
                "guests": [],
                "error": err_msg,
            },
        })
    else:
        guests = []
        vms_up = 0
        vms_total = 0
        lxc_up = 0
        lxc_total = 0
        if qm_rc == 0:
            for ln in qm_out.splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 3 and parts[0].isdigit():
                    st = parts[2].lower()
                    vms_total += 1
                    if st == "running":
                        vms_up += 1
                    guests.append({
                        "vmid": int(parts[0]),
                        "name": parts[1],
                        "type": "qemu",
                        "status": st,
                        "mem_mb": int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 0,
                        "disk_gb": parts[4] if len(parts) > 4 else "",
                    })
        if pct_rc == 0:
            for ln in pct_out.splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 3 and parts[0].isdigit():
                    st = parts[1].lower()
                    lxc_total += 1
                    if st == "running":
                        lxc_up += 1
                    guests.append({
                        "vmid": int(parts[0]),
                        "name": parts[-1],
                        "type": "lxc",
                        "status": st,
                        "mem_mb": 0,
                        "disk_gb": "",
                    })
        guests.sort(key=lambda g: g["vmid"])
        vm_part = f"{vms_up} VM" if vms_total == vms_up else f"{vms_up}/{vms_total} VM"
        lxc_part = f"{lxc_up} LXC" if lxc_total == lxc_up else f"{lxc_up}/{lxc_total} LXC"
        facts.append({
            "probe_slug": "proxmox",
            "summary_badge": f"PVE ({vm_part} · {lxc_part})",
            "status": "ok",
            "data": {
                "version": pve_ver,
                "running_vms": vms_up,
                "total_vms": vms_total,
                "running_lxc": lxc_up,
                "total_lxc": lxc_total,
                "guests": guests[:150],
            },
        })

if shutil.which("zpool"):
    zp_rc, zp_out, _ = run_priv("zpool", "list -H -o name,size,alloc,free,cap,health")
    if zp_rc == 0 and zp_out:
        pools = []
        degraded = False
        for ln in zp_out.splitlines():
            p = ln.split("\t")
            if len(p) >= 6:
                if p[5].upper() != "ONLINE":
                    degraded = True
                pools.append({"name": p[0], "size": p[1], "alloc": p[2], "free": p[3], "cap": p[4], "health": p[5]})
        if pools:
            facts.append({
                "probe_slug": "zfs",
                "summary_badge": f"ZFS ({len(pools)} pool{'s' if len(pools) != 1 else ''} · {'DEGRADED' if degraded else 'ONLINE'})",
                "status": "warning" if degraded else "ok",
                "data": {"pools": pools},
            })

def read_first(path):
    try:
        return open(path, encoding="utf-8", errors="ignore").read().strip()
    except Exception:
        return ""

manufacturer = read_first("/sys/class/dmi/id/sys_vendor")
model = read_first("/sys/class/dmi/id/product_name")
serial_number = read_first("/sys/class/dmi/id/product_serial")
bios_version = read_first("/sys/class/dmi/id/bios_version")

mac_addr = ""
ip_addrs = []
ip_out = run("ip -o -4 addr show scope global 2>/dev/null")
for line in ip_out.splitlines():
    parts = line.split()
    if len(parts) >= 4:
        ip_addrs.append(parts[3].split("/")[0])
link_out = run("ip -o link show 2>/dev/null")
for line in link_out.splitlines():
    if "LOOPBACK" in line:
        continue
    if "link/ether " in line:
        mac_addr = line.split("link/ether ", 1)[1].split()[0].upper()
        break

last_user = ""
who_out = run("who 2>/dev/null | head -n 1")
if who_out:
    last_user = who_out.split()[0]
else:
    last_out = run("last -n 1 -w 2>/dev/null | head -n 1")
    if last_out and not last_out.startswith(("wtmp", "reboot")):
        last_user = last_out.split()[0]

# Security & health posture
luks_out = run("lsblk -o NAME,FSTYPE 2>/dev/null | grep -i crypt || true")
disk_enc = "LUKS/dm-crypt active" if luks_out else "None detected"
fw_state = "Unknown"
if shutil.which("ufw"):
    fw_state = f"ufw: {run('ufw status 2>/dev/null | head -n 1')}"
elif shutil.which("firewall-cmd"):
    fw_state = f"firewalld: {run('firewall-cmd --state 2>/dev/null')}"
elif shutil.which("nft"):
    fw_state = "nftables present"

local_admins = []
try:
    for line in open("/etc/group", encoding="utf-8", errors="ignore"):
        parts = line.strip().split(":")
        if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin") and parts[3]:
            for u in parts[3].split(","):
                if u and u not in local_admins:
                    local_admins.append(u)
except Exception:
    pass

listen_ports = []
ss_out = run("ss -tlnH 2>/dev/null | awk '{print $4}' | rev | cut -d: -f1 | rev | sort -nu | head -n 30")
for p in ss_out.splitlines():
    if p.isdigit():
        listen_ports.append(int(p))

key_services = []
if shutil.which("systemctl"):
    for svc in ("ssh", "sshd", "docker", "ufw", "firewalld", "cron", "lux-agent"):
        st = run(f"systemctl is-active {svc} 2>/dev/null")
        if st in ("active", "inactive", "failed"):
            key_services.append({"name": svc, "status": st})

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
        "manufacturer": manufacturer,
        "model": model,
        "serial_number": serial_number,
        "bios_version": bios_version,
        "mac_address": mac_addr,
        "ip_addresses": ip_addrs,
        "last_logged_in_user": last_user,
        "disks": disks,
    },
    "security_info": {
        "disk_encryption": disk_enc,
        "antivirus": {"product": "Linux", "enabled": bool(shutil.which("clamd") or shutil.which("crowdsec"))},
        "firewall": fw_state,
        "local_admins": local_admins,
        "listening_ports": listen_ports,
        "services": key_services,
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
