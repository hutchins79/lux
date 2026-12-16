"""Linux POSIX/Python-assisted inventory collector returning Lux's canonical JSON schema."""

from __future__ import annotations

LINUX_INVENTORY_SH = r"""
set -eu
if command -v python3 >/dev/null 2>&1; then
python3 - <<'PY'
import json, os, platform, shutil, subprocess, time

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
apt_lists_age_hours = None
if shutil.which("apt"):
    out = run("apt list --upgradable 2>/dev/null | tail -n +2")
    for line in out.splitlines():
        if "/" in line:
            name = line.split("/", 1)[0].strip()
            pending.append({"id": name, "title": line.strip(), "severity": "Normal", "reboot_required": False})
    mtimes = []
    for p in ("/var/lib/apt/periodic/update-success-stamp", "/var/cache/apt/pkgcache.bin", "/var/lib/apt/lists"):
        try:
            if os.path.exists(p):
                mtimes.append(os.path.getmtime(p))
        except Exception:
            pass
    if mtimes:
        apt_lists_age_hours = max(0, int((time.time() - max(mtimes)) // 3600))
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
    "apt_lists_age_hours": apt_lists_age_hours,
    "installed_software": software,
    "facts": facts,
}
print(json.dumps(payload, separators=(",", ":")))
PY
else
  set +e
  PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
  export PATH

  jesc() {
    printf '%s' "$1" | awk 'BEGIN{ORS=""} {gsub(/\\/,"&&"); gsub(/"/,"\\\""); gsub(/\t/,"\\t"); gsub(/\r/,""); if(NR>1) printf "\\n"; printf "%s",$0}'
  }

  HOST=$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf 'linux')
  KERN=$(uname -r 2>/dev/null || printf 'unknown')
  ARCH=$(uname -m 2>/dev/null || printf 'unknown')

  PRETTY="Linux $KERN"
  OS_ID="linux"
  if [ -r /etc/os-release ]; then
    _p=$(awk -F= '/^PRETTY_NAME=/{v=substr($0,13); gsub(/^"|"$/,"",v); print v; exit}' /etc/os-release 2>/dev/null)
    _i=$(awk -F= '/^ID=/{v=substr($0,4); gsub(/^"|"$/,"",v); print v; exit}' /etc/os-release 2>/dev/null)
    [ -n "$_p" ] && PRETTY="$_p"
    [ -n "$_i" ] && OS_ID="$_i"
  fi

  UPTIME_SEC=0
  if [ -r /proc/uptime ]; then
    UPTIME_SEC=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || printf '0')
  fi
  case "$UPTIME_SEC" in ''|*[!0-9]*) UPTIME_SEC=0;; esac

  RAM_TOTAL=0
  RAM_FREE=0
  if [ -r /proc/meminfo ]; then
    RAM_TOTAL=$(awk '/^MemTotal:/{printf "%d", $2/1024; exit}' /proc/meminfo 2>/dev/null || printf '0')
    RAM_FREE=$(awk '/^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{v=(a>0?a:f); printf "%d", v/1024}' /proc/meminfo 2>/dev/null || printf '0')
  fi
  case "$RAM_TOTAL" in ''|*[!0-9]*) RAM_TOTAL=0;; esac
  case "$RAM_FREE" in ''|*[!0-9]*) RAM_FREE=0;; esac

  CPU_MODEL="Unknown"
  if [ -r /proc/cpuinfo ]; then
    _cm=$(awk -F: 'tolower($1) ~ /^model name/{sub(/^[ \t]+/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null)
    [ -n "$_cm" ] && CPU_MODEL="$_cm"
  fi
  CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || printf '0')
  case "$CPU_CORES" in ''|*[!0-9]*) CPU_CORES=0;; esac

  MANUF=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null | head -n 1 | tr -d '\r')
  MODEL=$(cat /sys/class/dmi/id/product_name 2>/dev/null | head -n 1 | tr -d '\r')
  SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null | head -n 1 | tr -d '\r')
  BIOS=$(cat /sys/class/dmi/id/bios_version 2>/dev/null | head -n 1 | tr -d '\r')

  MAC_ADDR=$(ip -o link show 2>/dev/null | awk '!/LOOPBACK/ && /link\/ether/{for(i=1;i<=NF;i++) if($i=="link/ether"){print toupper($(i+1)); exit}}')
  IP_JSON=$(ip -o -4 addr show scope global 2>/dev/null | awk 'BEGIN{printf "["} {split($4,a,"/"); if(n++) printf ","; gsub(/\\/,"&&",a[1]); gsub(/"/,"\\\"",a[1]); printf "\"%s\"", a[1]} END{printf "]"}')
  [ -n "$IP_JSON" ] || IP_JSON="[]"

  LAST_USER=$(who 2>/dev/null | awk 'NR==1{print $1}')
  if [ -z "$LAST_USER" ]; then
    LAST_USER=$(last -n 1 -w 2>/dev/null | awk 'NR==1 && $1!="wtmp" && $1!="reboot"{print $1}')
  fi

  DISKS_JSON=$(df -PT -B1G -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2 | awk '
    BEGIN{printf "["}
    NF>=7 {
      pct=$6; sub(/%$/,"",pct)
      if (pct ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/) {
        mnt=$7; lbl=$2
        gsub(/\\/,"&&",mnt); gsub(/"/,"\\\"",mnt)
        gsub(/\\/,"&&",lbl); gsub(/"/,"\\\"",lbl)
        if(n++) printf ","
        printf "{\"mount\":\"%s\",\"label\":\"%s\",\"total_gb\":%s,\"free_gb\":%s,\"used_pct\":%s}", mnt, lbl, $3, $5, pct
      }
    }
    END{printf "]"}')
  [ -n "$DISKS_JSON" ] || DISKS_JSON="[]"

  REBOOT_REQ="false"
  if [ -e /var/run/reboot-required ]; then
    REBOOT_REQ="true"
  elif command -v needs-restarting >/dev/null 2>&1; then
    needs-restarting -r >/dev/null 2>&1
    [ "$?" -eq 1 ] && REBOOT_REQ="true"
  fi

  PENDING_JSON="[]"
  if command -v apt >/dev/null 2>&1; then
    PENDING_JSON=$(apt list --upgradable 2>/dev/null | tail -n +2 | awk '
      BEGIN{printf "["}
      /\// {
        split($0,a,"/"); id=a[1]; title=$0
        gsub(/^[ \t]+|[ \t]+$/,"",id); gsub(/^[ \t]+|[ \t]+$/,"",title)
        gsub(/\\/,"&&",id); gsub(/"/,"\\\"",id)
        gsub(/\\/,"&&",title); gsub(/"/,"\\\"",title)
        if(n++) printf ","
        printf "{\"id\":\"%s\",\"title\":\"%s\",\"severity\":\"Normal\",\"reboot_required\":false}", id, title
      }
      END{printf "]"}')
  elif command -v dnf >/dev/null 2>&1; then
    PENDING_JSON=$(dnf -q check-update 2>/dev/null | awk '
      BEGIN{printf "["}
      NF>=2 && $1 ~ /\./ && $0 !~ /^Last metadata/ {
        id=$1; title=$1 " " $2
        gsub(/\\/,"&&",id); gsub(/"/,"\\\"",id)
        gsub(/\\/,"&&",title); gsub(/"/,"\\\"",title)
        if(n++) printf ","
        printf "{\"id\":\"%s\",\"title\":\"%s\",\"severity\":\"Normal\",\"reboot_required\":false}", id, title
      }
      END{printf "]"}')
  elif command -v apk >/dev/null 2>&1; then
    PENDING_JSON=$(apk version -l '<' 2>/dev/null | tail -n +2 | awk '
      BEGIN{printf "["}
      NF>=1 {
        id=$1; title=$0
        gsub(/\\/,"&&",id); gsub(/"/,"\\\"",id)
        gsub(/\\/,"&&",title); gsub(/"/,"\\\"",title)
        if(n++) printf ","
        printf "{\"id\":\"%s\",\"title\":\"%s\",\"severity\":\"Normal\",\"reboot_required\":false}", id, title
      }
      END{printf "]"}')
  fi
  [ -n "$PENDING_JSON" ] || PENDING_JSON="[]"

  SOFTWARE_JSON="[]"
  if command -v dpkg-query >/dev/null 2>&1; then
    SOFTWARE_JSON=$(dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null | head -n 1500 | awk -F'\t' '
      BEGIN{printf "["}
      NF>=2 && $1!="" {
        nm=$1; vr=$2; pb=(NF>=3?$3:"")
        gsub(/\\/,"&&",nm); gsub(/"/,"\\\"",nm); gsub(/\r/,"",nm)
        gsub(/\\/,"&&",vr); gsub(/"/,"\\\"",vr); gsub(/\r/,"",vr)
        gsub(/\\/,"&&",pb); gsub(/"/,"\\\"",pb); gsub(/\r/,"",pb)
        if(n++) printf ","
        printf "{\"name\":\"%s\",\"version\":\"%s\",\"publisher\":\"%s\",\"install_date\":\"\"}", nm, vr, pb
      }
      END{printf "]"}')
  elif command -v rpm >/dev/null 2>&1; then
    SOFTWARE_JSON=$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>/dev/null | head -n 1500 | awk -F'\t' '
      BEGIN{printf "["}
      NF>=2 && $1!="" {
        nm=$1; vr=$2; pb=(NF>=3?$3:"")
        gsub(/\\/,"&&",nm); gsub(/"/,"\\\"",nm); gsub(/\r/,"",nm)
        gsub(/\\/,"&&",vr); gsub(/"/,"\\\"",vr); gsub(/\r/,"",vr)
        gsub(/\\/,"&&",pb); gsub(/"/,"\\\"",pb); gsub(/\r/,"",pb)
        if(n++) printf ","
        printf "{\"name\":\"%s\",\"version\":\"%s\",\"publisher\":\"%s\",\"install_date\":\"\"}", nm, vr, pb
      }
      END{printf "]"}')
  fi
  [ -n "$SOFTWARE_JSON" ] || SOFTWARE_JSON="[]"

  DISK_ENC="None detected"
  if lsblk -o NAME,FSTYPE 2>/dev/null | grep -qi crypt; then
    DISK_ENC="LUKS/dm-crypt active"
  fi

  FW_STATE="Unknown"
  if command -v ufw >/dev/null 2>&1; then
    FW_STATE="ufw: $(ufw status 2>/dev/null | head -n 1)"
  elif command -v firewall-cmd >/dev/null 2>&1; then
    FW_STATE="firewalld: $(firewall-cmd --state 2>/dev/null)"
  elif command -v nft >/dev/null 2>&1; then
    FW_STATE="nftables present"
  fi

  AV_ENABLED="false"
  if command -v clamd >/dev/null 2>&1 || command -v crowdsec >/dev/null 2>&1; then
    AV_ENABLED="true"
  fi

  ADMINS_JSON=$(awk -F: '$1=="sudo"||$1=="wheel"||$1=="admin"{n=split($4,a,","); for(i=1;i<=n;i++) if(a[i]!="" && !seen[a[i]]++){out=out (c++?",":"") "\"" a[i] "\""}} END{printf "[%s]", out}' /etc/group 2>/dev/null)
  [ -n "$ADMINS_JSON" ] || ADMINS_JSON="[]"

  PORTS_JSON=$(ss -tlnH 2>/dev/null | awk '{n=split($4,a,":"); p=a[n]; if(p ~ /^[0-9]+$/) print p}' | sort -nu | head -n 30 | awk 'BEGIN{printf "["} {if(n++) printf ","; printf "%s",$1} END{printf "]"}')
  [ -n "$PORTS_JSON" ] || PORTS_JSON="[]"

  SVCS_JSON="[]"
  if command -v systemctl >/dev/null 2>&1; then
    SVCS_JSON="["
    _ssep=""
    for _svc in ssh sshd docker ufw firewalld cron lux-agent; do
      _st=$(systemctl is-active "$_svc" 2>/dev/null)
      case "$_st" in
        active|inactive|failed)
          SVCS_JSON="${SVCS_JSON}${_ssep}{\"name\":\"${_svc}\",\"status\":\"${_st}\"}"
          _ssep=","
          ;;
      esac
    done
    SVCS_JSON="${SVCS_JSON}]"
  fi

  FACTS_JSON="["
  _fsep=""

  if command -v docker >/dev/null 2>&1; then
    DVER=$(docker --version 2>/dev/null)
    _derr_file=$(mktemp 2>/dev/null || printf '/tmp/lux_derr_%s' "$$")
    DPS=$(docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}' 2>"$_derr_file")
    DRC=$?
    DERR=$(cat "$_derr_file" 2>/dev/null)
    if [ "$DRC" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
      DPS2=$(sudo -n docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}' 2>"$_derr_file")
      DRC2=$?
      if [ "$DRC2" -eq 0 ]; then
        DPS="$DPS2"
        DRC=0
        DERR=""
      else
        _e2=$(cat "$_derr_file" 2>/dev/null)
        [ -n "$_e2" ] && DERR="$_e2"
      fi
    fi
    rm -f "$_derr_file" 2>/dev/null

    if [ "$DRC" -ne 0 ]; then
      _dl=$(printf '%s' "$DERR" | tr 'A-Z' 'a-z')
      case "$_dl" in
        *"permission denied"*) DBADGE="Docker (no socket access)";;
        *"cannot connect"*|*"is the docker daemon running"*) DBADGE="Docker (daemon down)";;
        *) DBADGE="Docker (query error)";;
      esac
      _dfact=$(printf '{"probe_slug":"docker","summary_badge":"%s","status":"warning","data":{"version":"%s","running_containers":0,"total_containers":0,"error":"%s"}}' \
        "$(jesc "$DBADGE")" "$(jesc "$DVER")" "$(jesc "$(printf '%s' "$DERR" | head -c 240)")")
      FACTS_JSON="${FACTS_JSON}${_fsep}${_dfact}"
      _fsep=","
    else
      DOCKGE_DIR=0
      if [ -d /opt/dockge ] || [ -d /docker/dockge ]; then DOCKGE_DIR=1; fi
      _dfact=$(DVER_ENV="$DVER" printf '%s\n' "$DPS" | DVER_ENV="$DVER" awk -F'\t' -v ddir="$DOCKGE_DIR" '
        function esc(s){gsub(/\\/,"&&",s); gsub(/"/,"\\\"",s); gsub(/\r/,"",s); gsub(/\t/,"\\t",s); return s}
        BEGIN{run=0; stop=0; dockge=ddir+0; cjson=""; ccnt=0; scnt=0; dver=esc(ENVIRON["DVER_ENV"])}
        $1!="" {
          nm=$1; img=$2; st=tolower($3); stat=$4; stk=$5
          isup=(st=="running" || tolower(stat) ~ /^up/)
          if(isup) run++; else stop++
          if(st=="") st=(isup?"running":"exited")
          if(index(tolower(nm " " img " " stk),"dockge")>0) dockge=1
          if(stk!="") {
            if(!(stk in stot)) { sorder[scnt++]=stk; stot[stk]=0; srun[stk]=0 }
            stot[stk]++; if(isup) srun[stk]++
          }
          if(ccnt<100) {
            if(ccnt>0) cjson=cjson ","
            cjson=cjson sprintf("{\"name\":\"%s\",\"image\":\"%s\",\"state\":\"%s\",\"status\":\"%s\",\"stack\":\"%s\"}", esc(nm), esc(img), esc(st), esc(stat), esc(stk))
            ccnt++
          }
        }
        END{
          tot=run+stop
          sjson=""
          for(i=0;i<scnt;i++){
            k=sorder[i]
            if(i>0) sjson=sjson ","
            sst=(srun[k]>0 ? sprintf("running(%d)", srun[k]) : "exited")
            sjson=sjson sprintf("{\"name\":\"%s\",\"running\":%d,\"total\":%d,\"status\":\"%s\"}", esc(k), srun[k], stot[k], sst)
          }
          cpart=(stop==0 ? sprintf("%d up", run) : sprintf("%d/%d up", run, tot))
          spart=(scnt>0 ? sprintf(" · %d stack%s", scnt, (scnt==1?"":"s")) : "")
          badge=sprintf("Docker (%s%s)", cpart, spart)
          printf "{\"probe_slug\":\"docker\",\"summary_badge\":\"%s\",\"status\":\"ok\",\"data\":{\"version\":\"%s\",\"dockge\":%s,\"running_containers\":%d,\"stopped_containers\":%d,\"total_containers\":%d,\"stacks\":[%s],\"containers\":[%s]}}", \
            esc(badge), dver, (dockge?"true":"false"), run, stop, tot, sjson, cjson
        }')
      if [ -n "$_dfact" ]; then
        FACTS_JSON="${FACTS_JSON}${_fsep}${_dfact}"
        _fsep=","
      fi
    fi
  fi

  if command -v pveversion >/dev/null 2>&1; then
    PVER=$(pveversion 2>/dev/null)
    _pef=$(mktemp 2>/dev/null || printf '/tmp/lux_perr_%s' "$$")
    QM_OUT=$(qm list 2>"$_pef"); QM_RC=$?; QM_ERR=$(cat "$_pef" 2>/dev/null)
    if [ "$QM_RC" -ne 0 ] && [ "$(id -u 2>/dev/null)" != "0" ] && command -v sudo >/dev/null 2>&1; then
      QM_OUT=$(sudo -n qm list 2>"$_pef"); QM_RC=$?; QM_ERR=$(cat "$_pef" 2>/dev/null)
    fi
    PCT_OUT=$(pct list 2>"$_pef"); PCT_RC=$?; PCT_ERR=$(cat "$_pef" 2>/dev/null)
    if [ "$PCT_RC" -ne 0 ] && [ "$(id -u 2>/dev/null)" != "0" ] && command -v sudo >/dev/null 2>&1; then
      PCT_OUT=$(sudo -n pct list 2>"$_pef"); PCT_RC=$?; PCT_ERR=$(cat "$_pef" 2>/dev/null)
    fi
    rm -f "$_pef" 2>/dev/null
    if [ "$QM_RC" -ne 0 ] && [ "$PCT_RC" -ne 0 ]; then
      _perr="${QM_ERR:-$PCT_ERR}"
      [ -n "$_perr" ] || _perr="Cannot query qm/pct"
      command -v sudo >/dev/null 2>&1 || _perr="${_perr} (install sudo or connect as root)"
      _pfact=$(printf '{"probe_slug":"proxmox","summary_badge":"PVE (needs root/sudo)","status":"warning","data":{"version":"%s","running_vms":0,"total_vms":0,"running_lxc":0,"total_lxc":0,"guests":[],"error":"%s"}}' \
        "$(jesc "$PVER")" "$(jesc "$(printf '%s' "$_perr" | head -c 240)")")
    else
      _pfact=$({
        [ "$QM_RC" -eq 0 ] && printf '%s\n' "$QM_OUT" | tail -n +2 | awk 'NF>=3 && $1~/^[0-9]+$/{print "qemu\t"$1"\t"$2"\t"tolower($3)"\t"(NF>3?$4:0)"\t"(NF>4?$5:"")}'
        [ "$PCT_RC" -eq 0 ] && printf '%s\n' "$PCT_OUT" | tail -n +2 | awk 'NF>=3 && $1~/^[0-9]+$/{print "lxc\t"$1"\t"$NF"\t"tolower($2)"\t0\t"}'
      } | PVER_ENV="$PVER" awk -F'\t' '
        function esc(s){gsub(/\\/,"&&",s); gsub(/"/,"\\\"",s); return s}
        BEGIN{vu=0;vt=0;lu=0;lt=0;gjson="";gc=0;pver=esc(ENVIRON["PVER_ENV"])}
        NF>=4 {
          tp=$1; id=$2; nm=$3; st=$4; mem=($5~/^[0-9]+$/?$5:0); dsk=$6
          if(tp=="qemu"){vt++; if(st=="running") vu++} else {lt++; if(st=="running") lu++}
          if(gc>0) gjson=gjson ","
          gjson=gjson sprintf("{\"vmid\":%s,\"name\":\"%s\",\"type\":\"%s\",\"status\":\"%s\",\"mem_mb\":%s,\"disk_gb\":\"%s\"}", id, esc(nm), tp, esc(st), mem, esc(dsk))
          gc++
        }
        END{
          vp=(vt==vu ? sprintf("%d VM", vu) : sprintf("%d/%d VM", vu, vt))
          lp=(lt==lu ? sprintf("%d LXC", lu) : sprintf("%d/%d LXC", lu, lt))
          printf "{\"probe_slug\":\"proxmox\",\"summary_badge\":\"PVE (%s · %s)\",\"status\":\"ok\",\"data\":{\"version\":\"%s\",\"running_vms\":%d,\"total_vms\":%d,\"running_lxc\":%d,\"total_lxc\":%d,\"guests\":[%s]}}", \
            vp, lp, pver, vu, vt, lu, lt, gjson
        }')
    fi
    if [ -n "$_pfact" ]; then
      FACTS_JSON="${FACTS_JSON}${_fsep}${_pfact}"
      _fsep=","
    fi
  fi

  if command -v zpool >/dev/null 2>&1; then
    ZP_OUT=$(zpool list -H -o name,size,alloc,free,cap,health 2>/dev/null); ZP_RC=$?
    if [ "$ZP_RC" -ne 0 ] && [ "$(id -u 2>/dev/null)" != "0" ] && command -v sudo >/dev/null 2>&1; then
      ZP_OUT=$(sudo -n zpool list -H -o name,size,alloc,free,cap,health 2>/dev/null); ZP_RC=$?
    fi
    if [ "$ZP_RC" -eq 0 ] && [ -n "$ZP_OUT" ]; then
      _zfact=$(printf '%s\n' "$ZP_OUT" | awk -F'\t' '
        function esc(s){gsub(/\\/,"&&",s); gsub(/"/,"\\\"",s); return s}
        BEGIN{n=0; deg=0; pjson=""}
        NF>=6 {
          if(toupper($6)!="ONLINE") deg=1
          if(n>0) pjson=pjson ","
          pjson=pjson sprintf("{\"name\":\"%s\",\"size\":\"%s\",\"alloc\":\"%s\",\"free\":\"%s\",\"cap\":\"%s\",\"health\":\"%s\"}", esc($1), esc($2), esc($3), esc($4), esc($5), esc($6))
          n++
        }
        END{
          if(n>0) printf "{\"probe_slug\":\"zfs\",\"summary_badge\":\"ZFS (%d pool%s · %s)\",\"status\":\"%s\",\"data\":{\"pools\":[%s]}}", \
            n, (n==1?"":"s"), (deg?"DEGRADED":"ONLINE"), (deg?"warning":"ok"), pjson
        }')
      if [ -n "$_zfact" ]; then
        FACTS_JSON="${FACTS_JSON}${_fsep}${_zfact}"
        _fsep=","
      fi
    fi
  fi

  FACTS_JSON="${FACTS_JSON}]"

  APT_AGE_JSON="null"
  if command -v apt >/dev/null 2>&1; then
    _now_ts=$(date +%s 2>/dev/null || echo 0)
    _best_mt=0
    for _ap in /var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin /var/lib/apt/lists; do
      if [ -e "$_ap" ]; then
        _mt=$(stat -c %Y "$_ap" 2>/dev/null || echo 0)
        case "$_mt" in *[!0-9]*|"") _mt=0;; esac
        if [ "$_mt" -gt "$_best_mt" ]; then _best_mt="$_mt"; fi
      fi
    done
    if [ "$_now_ts" -gt 0 ] && [ "$_best_mt" -gt 0 ] && [ "$_now_ts" -ge "$_best_mt" ]; then
      APT_AGE_JSON=$(( (_now_ts - _best_mt) / 3600 ))
    fi
  fi

  printf '{"os_family":"linux","hostname":"%s","domain_or_workgroup":"%s","os_version_summary":"%s (%s)","uptime_seconds":%s,"os_info":{"caption":"%s","kernel":"%s","architecture":"%s"},"hardware_info":{"cpu_model":"%s","cpu_cores":%s,"ram_total_mb":%s,"ram_free_mb":%s,"manufacturer":"%s","model":"%s","serial_number":"%s","bios_version":"%s","mac_address":"%s","ip_addresses":%s,"last_logged_in_user":"%s","disks":%s},"security_info":{"disk_encryption":"%s","antivirus":{"product":"Linux","enabled":%s},"firewall":"%s","local_admins":%s,"listening_ports":%s,"services":%s},"reboot_required":%s,"pending_updates":%s,"apt_lists_age_hours":%s,"installed_software":%s,"facts":%s}\n' \
    "$(jesc "$HOST")" "$(jesc "$OS_ID")" "$(jesc "$PRETTY")" "$(jesc "$KERN")" "$UPTIME_SEC" \
    "$(jesc "$PRETTY")" "$(jesc "$KERN")" "$(jesc "$ARCH")" \
    "$(jesc "$CPU_MODEL")" "$CPU_CORES" "$RAM_TOTAL" "$RAM_FREE" \
    "$(jesc "$MANUF")" "$(jesc "$MODEL")" "$(jesc "$SERIAL")" "$(jesc "$BIOS")" \
    "$(jesc "$MAC_ADDR")" "$IP_JSON" "$(jesc "$LAST_USER")" "$DISKS_JSON" \
    "$(jesc "$DISK_ENC")" "$AV_ENABLED" "$(jesc "$FW_STATE")" "$ADMINS_JSON" "$PORTS_JSON" "$SVCS_JSON" \
    "$REBOOT_REQ" "$PENDING_JSON" "$APT_AGE_JSON" "$SOFTWARE_JSON" "$FACTS_JSON"
fi
"""
