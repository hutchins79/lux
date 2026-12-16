package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Collect gathers normalized host inventory matching Lux's canonical server schema.
// Returns a real error on collection failure so callers never wipe existing server inventory.
func Collect(ctx context.Context) (map[string]any, error) {
	hostname, _ := os.Hostname()
	if runtime.GOOS == "windows" {
		return collectWindows(ctx)
	}
	return collectLinux(ctx, hostname)
}

func collectWindows(ctx context.Context) (map[string]any, error) {
	ps := `$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$csp = Get-CimInstance Win32_ComputerSystemProduct
$bios = Get-CimInstance Win32_BIOS
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE")
$macAddr = ''
$ipList = @()
foreach ($n in $nics) {
    if (-not $macAddr -and $n.MACAddress) { $macAddr = [string]$n.MACAddress }
    foreach ($ip in @($n.IPAddress)) {
        if ($ip -and $ip -notlike 'fe80*' -and $ip -notlike '127.*' -and $ip -notlike '169.254.*') { $ipList += [string]$ip }
    }
}
$ipList = @($ipList | Select-Object -Unique)
$lastUser = if ($cs -and $cs.UserName) { [string]$cs.UserName } else { '' }
if (-not $lastUser) {
    try { $lastUser = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -Name LastLoggedOnUser).LastLoggedOnUser } catch {}
}

$bitlocker = 'Unknown'
try {
    $blv = @(Get-BitLockerVolume -ErrorAction Stop)
    if ($blv.Count -gt 0) {
        $bitlocker = ($blv | ForEach-Object { "$($_.MountPoint): $($_.ProtectionStatus) ($($_.EncryptionPercentage)%)" }) -join '; '
    }
} catch { $bitlocker = 'Unavailable' }

$avInfo = [ordered]@{ product = 'Windows Defender'; enabled = $false; realtime = $false; sig_age_days = $null }
try {
    $mpSt = Get-MpComputerStatus -ErrorAction Stop
    $avInfo.enabled = [bool]$mpSt.AntivirusEnabled
    $avInfo.realtime = [bool]$mpSt.RealTimeProtectionEnabled
    $avInfo.sig_age_days = [int]$mpSt.AntivirusSignatureAge
} catch {}

$fwProfiles = @()
try {
    $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { "$($_.Name):$(if ($_.Enabled) {'On'} else {'Off'})" })
} catch {}

$localAdmins = @()
try {
    $localAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object -First 25 | ForEach-Object { [string]$_.Name })
} catch {}

$listenPorts = @()
try {
    $listenPorts = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object | Select-Object -First 30)
} catch {}

$keyServices = @()
try {
    $svcNames = @('sshd','WinDefend','W32Time','wuauserv','LanmanServer','Spooler','QBCFMonitorService','lux-agent')
    $keyServices = @(Get-Service -Name $svcNames -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ name = $_.Name; status = [string]$_.Status }
    })
} catch {}

$dv = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
$bld = if ($cv.UBR -ne $null) { "$($cv.CurrentBuild).$($cv.UBR)" } else { "$($cv.CurrentBuild)" }
$uptimeSec = if ($os -and $os.LastBootUpTime) { [int][math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds) } else { 0 }

$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $u = if ($_.Size -gt 0) { [int][math]::Round((($_.Size - $_.FreeSpace)/$_.Size)*100) } else { 0 }
    [ordered]@{
        mount = $_.DeviceID
        label = $_.VolumeName
        total_gb = [math]::Round($_.Size/1GB, 2)
        free_gb = [math]::Round($_.FreeSpace/1GB, 2)
        used_pct = $u
    }
})

$rebootReasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rebootReasons += 'CBS:RebootPending' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress') { $rebootReasons += 'CBS:RebootInProgress' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $rebootReasons += 'WindowsUpdate:RebootRequired' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\PostRebootReporting') { $rebootReasons += 'WindowsUpdate:PostRebootReporting' }
$reb = ($rebootReasons.Count -gt 0)

$pending = @()
try {
    $s = New-Object -ComObject Microsoft.Update.Session
    $srch = $s.CreateUpdateSearcher()
    $srch.Online = $false
    $res = $srch.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $res.Updates) {
        $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
        $pending += [ordered]@{
            id = if ($kbs.Count -gt 0) { $kbs[0] } else { $u.Identity.UpdateID }
            title = $u.Title
            severity = if ($u.MsrcSeverity) { $u.MsrcSeverity } else { 'Normal' }
            reboot_required = [bool]$u.RebootRequired
        }
    }
} catch {}

$sw = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName } | Sort-Object DisplayName -Unique | ForEach-Object {
    [ordered]@{
        name = [string]$_.DisplayName
        version = [string]$_.DisplayVersion
        publisher = [string]$_.Publisher
        install_date = [string]$_.InstallDate
    }
})

$facts = @()
$qb = @($sw | Where-Object { $_.name -like '*QuickBooks*' -and $_.name -notlike '*Tool Hub*' })
if ($qb.Count -gt 0) {
    $rLevel = ''
    foreach ($kp in @('HKLM:\SOFTWARE\Intuit\QuickBooks*','HKLM:\SOFTWARE\WOW6432Node\Intuit\QuickBooks*')) {
        foreach ($item in (Get-ItemProperty $kp -ErrorAction SilentlyContinue)) {
            if ($item.ReleaseLevel) { $rLevel = [string]$item.ReleaseLevel }
            elseif ($item.Version -and -not $rLevel) { $rLevel = [string]$item.Version }
        }
    }
    if (-not $rLevel -and $qb[0].version -match 'R\d+') { $rLevel = $Matches[0] }
    $defEx = @()
    try { $defEx = @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ -like '*Intuit*' -or $_ -like '*QuickBooks*' }) } catch {}
    $badge = if ($rLevel) { "QBD $($qb[0].version) $rLevel".Trim() } else { "QBD $($qb[0].version)".Trim() }
    $facts += [ordered]@{
        probe_slug = 'qbd'
        summary_badge = $badge
        status = if ($defEx.Count -eq 0) { 'warning' } else { 'ok' }
        data = [ordered]@{
            edition = $qb[0].name
            version = $qb[0].version
            release_level = $rLevel
            defender_exclusions = $defEx
            defender_exclusions_ok = ($defEx.Count -gt 0)
        }
    }
}

[ordered]@{
    os_family = 'windows'
    hostname = $env:COMPUTERNAME
    domain_or_workgroup = if ($cs -and $cs.PartOfDomain) { "DOMAIN:$($cs.Domain)" } else { "WORKGROUP:$($cs.Workgroup)" }
    os_version_summary = "$($os.Caption) $dv ($bld)".Trim()
    uptime_seconds = $uptimeSec
    os_info = [ordered]@{ caption = $os.Caption; display_version = $dv; build = $bld; architecture = $os.OSArchitecture; reboot_reasons = $rebootReasons }
    hardware_info = [ordered]@{
        cpu_model = if ($cpu) { $cpu.Name.Trim() } else { 'Unknown' }
        cpu_cores = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { [int]$env:NUMBER_OF_PROCESSORS }
        ram_total_mb = if ($cs) { [int][math]::Round($cs.TotalPhysicalMemory/1MB) } else { 0 }
        manufacturer = if ($cs -and $cs.Manufacturer) { $cs.Manufacturer.Trim() } else { '' }
        model = if ($cs -and $cs.Model) { $cs.Model.Trim() } else { '' }
        serial_number = if ($bios -and $bios.SerialNumber) { $bios.SerialNumber.Trim() } elseif ($csp) { [string]$csp.IdentifyingNumber } else { '' }
        bios_version = if ($bios -and $bios.SMBIOSBIOSVersion) { $bios.SMBIOSBIOSVersion.Trim() } else { '' }
        mac_address = $macAddr
        ip_addresses = $ipList
        last_logged_in_user = $lastUser
        disks = $disks
    }
    security_info = [ordered]@{
        disk_encryption = $bitlocker
        antivirus = $avInfo
        firewall = ($fwProfiles -join ', ')
        local_admins = $localAdmins
        listening_ports = $listenPorts
        services = $keyServices
    }
    reboot_required = [bool]$reb
    pending_updates = $pending
    installed_software = $sw
    facts = $facts
} | ConvertTo-Json -Depth 6 -Compress
`
	tmpFile, err := os.CreateTemp("", "lux-inv-*.ps1")
	if err != nil {
		return nil, fmt.Errorf("create temp inventory script: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	// Write UTF-8 with BOM so Windows PowerShell 5.1 reads Unicode cleanly and never mangles quotes via -Command.
	if _, err := tmpFile.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte(ps)...)); err != nil {
		tmpFile.Close()
		return nil, fmt.Errorf("write temp inventory script: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp inventory script: %w", err)
	}

	tctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", tmpPath)
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("windows inventory failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	// Find the JSON object line in stdout (tolerating any stray module/warning lines).
	var jsonLine string
	for _, line := range strings.Split(out.String(), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			jsonLine = trimmed
		}
	}
	if jsonLine == "" {
		return nil, fmt.Errorf("windows inventory returned no JSON payload (stderr=%s)", strings.TrimSpace(stderr.String()))
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonLine), &parsed); err != nil {
		return nil, fmt.Errorf("windows inventory invalid JSON: %w", err)
	}
	return parsed, nil
}

func collectLinux(ctx context.Context, hostname string) (map[string]any, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	pretty := "Linux"
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				break
			}
		}
	}

	kernel := runtime.GOARCH
	if out, err := exec.CommandContext(tctx, "uname", "-r").Output(); err == nil {
		kernel = strings.TrimSpace(string(out))
	}

	uptimeSec := 0
	if rawUp, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(rawUp))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				uptimeSec = int(f)
			}
		}
	}

	disks := []map[string]any{}
	if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "df -PT -B1G -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2").Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Fields(line)
			if len(f) >= 7 {
				tot, _ := strconv.ParseFloat(f[2], 64)
				free, _ := strconv.ParseFloat(f[4], 64)
				pct, _ := strconv.Atoi(strings.TrimSuffix(f[5], "%"))
				disks = append(disks, map[string]any{
					"mount": f[6], "label": f[1], "total_gb": tot, "free_gb": free, "used_pct": pct,
				})
			}
		}
	}

	_, err := os.Stat("/var/run/reboot-required")
	rebootReq := err == nil
	if !rebootReq {
		if _, lpErr := exec.LookPath("needs-restarting"); lpErr == nil {
			if nrErr := exec.CommandContext(tctx, "needs-restarting", "-r").Run(); nrErr != nil {
				if exitErr, ok := nrErr.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
					rebootReq = true
				}
			}
		}
	}

	ramTotalMB := 0
	ramFreeMB := 0
	if rawMem, err := os.ReadFile("/proc/meminfo"); err == nil {
		var availKB, freeKB int
		for _, line := range strings.Split(string(rawMem), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			kb, _ := strconv.Atoi(f[1])
			switch f[0] {
			case "MemTotal:":
				ramTotalMB = kb / 1024
			case "MemAvailable:":
				availKB = kb
			case "MemFree:":
				freeKB = kb
			}
		}
		if availKB > 0 {
			ramFreeMB = availKB / 1024
		} else {
			ramFreeMB = freeKB / 1024
		}
	}

	cpuModel := "Unknown"
	if rawCPU, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(rawCPU), "\n") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "model name") {
				if idx := strings.Index(line, ":"); idx >= 0 {
					if v := strings.TrimSpace(line[idx+1:]); v != "" {
						cpuModel = v
						break
					}
				}
			}
		}
	}

	readDMI := func(name string) string {
		if b, err := os.ReadFile("/sys/class/dmi/id/" + name); err == nil {
			return strings.TrimSpace(string(b))
		}
		return ""
	}
	macAddr := ""
	ipAddrs := []string{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if macAddr == "" && len(iface.HardwareAddr) > 0 {
				macAddr = strings.ToUpper(iface.HardwareAddr.String())
			}
			if addrs, err := iface.Addrs(); err == nil {
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok {
						if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
							ipAddrs = append(ipAddrs, ip4.String())
						}
					}
				}
			}
		}
	}

	pending := []map[string]any{}
	aptAgeHours := -1
	if _, err := exec.LookPath("apt"); err == nil {
		if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "apt list --upgradable 2>/dev/null | tail -n +2").Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if strings.Contains(line, "/") {
					name := strings.SplitN(line, "/", 2)[0]
					pending = append(pending, map[string]any{"id": name, "title": strings.TrimSpace(line), "severity": "Normal", "reboot_required": false})
				}
			}
		}
		var newest time.Time
		for _, p := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/cache/apt/pkgcache.bin", "/var/lib/apt/lists"} {
			if st, statErr := os.Stat(p); statErr == nil && st.ModTime().After(newest) {
				newest = st.ModTime()
			}
		}
		if !newest.IsZero() {
			if hrs := int(time.Since(newest).Hours()); hrs >= 0 {
				aptAgeHours = hrs
			}
		}
	} else if _, err := exec.LookPath("dnf"); err == nil {
		out, _ := exec.CommandContext(tctx, "/bin/sh", "-c", "dnf -q check-update 2>/dev/null").Output()
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.Contains(f[0], ".") && !strings.HasPrefix(line, "Last metadata") {
				pending = append(pending, map[string]any{"id": f[0], "title": f[0] + " " + f[1], "severity": "Normal", "reboot_required": false})
			}
		}
	} else if _, err := exec.LookPath("apk"); err == nil {
		if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "apk version -l '<' 2>/dev/null | tail -n +2").Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				f := strings.Fields(line)
				if len(f) >= 1 {
					pending = append(pending, map[string]any{"id": f[0], "title": strings.TrimSpace(line), "severity": "Normal", "reboot_required": false})
				}
			}
		}
	}

	payload := map[string]any{
		"os_family":           "linux",
		"hostname":            strings.Split(hostname, ".")[0],
		"domain_or_workgroup": "linux",
		"os_version_summary":  pretty + " (" + kernel + ")",
		"uptime_seconds":      uptimeSec,
		"os_info":             map[string]any{"caption": pretty, "kernel": kernel, "architecture": runtime.GOARCH},
		"hardware_info": map[string]any{
			"cpu_model":     cpuModel,
			"cpu_cores":     runtime.NumCPU(),
			"ram_total_mb":  ramTotalMB,
			"ram_free_mb":   ramFreeMB,
			"manufacturer":  readDMI("sys_vendor"),
			"model":         readDMI("product_name"),
			"serial_number": readDMI("product_serial"),
			"bios_version":  readDMI("bios_version"),
			"mac_address":   macAddr,
			"ip_addresses":  ipAddrs,
			"disks":         disks,
		},
		"reboot_required": rebootReq,
		"pending_updates": pending,
	}
	if aptAgeHours >= 0 {
		payload["apt_lists_age_hours"] = aptAgeHours
	}

	facts := collectLinuxFacts(tctx)
	if len(facts) > 0 {
		payload["facts"] = facts
	}

	// Only include installed_software when we successfully queried dpkg or rpm (never wipe server DB on empty)
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "dpkg-query -W -f='${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null | head -n 1500").Output(); err == nil {
			sw := []map[string]any{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				parts := strings.Split(line, "\t")
				if len(parts) >= 2 && parts[0] != "" {
					pub := ""
					if len(parts) > 2 {
						pub = parts[2]
					}
					sw = append(sw, map[string]any{"name": parts[0], "version": parts[1], "publisher": pub, "install_date": ""})
				}
			}
			payload["installed_software"] = sw
		}
	} else if _, err := exec.LookPath("rpm"); err == nil {
		if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>/dev/null | head -n 1500").Output(); err == nil {
			sw := []map[string]any{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				parts := strings.Split(line, "\t")
				if len(parts) >= 2 && parts[0] != "" {
					pub := ""
					if len(parts) > 2 {
						pub = parts[2]
					}
					sw = append(sw, map[string]any{"name": parts[0], "version": parts[1], "publisher": pub, "install_date": ""})
				}
			}
			payload["installed_software"] = sw
		}
	}

	return payload, nil
}

func collectLinuxFacts(ctx context.Context) []map[string]any {
	var facts []map[string]any
	if _, err := exec.LookPath("docker"); err == nil {
		verOut, _ := exec.CommandContext(ctx, "docker", "--version").Output()
		dver := strings.TrimSpace(string(verOut))

		psCmd := exec.CommandContext(ctx, "docker", "ps", "-a", "--format", "{{json .}}")
		var psOut, psErr bytes.Buffer
		psCmd.Stdout = &psOut
		psCmd.Stderr = &psErr
		err := psCmd.Run()
		usedSudo := false
		if err != nil {
			if _, serr := exec.LookPath("sudo"); serr == nil {
				psCmd2 := exec.CommandContext(ctx, "sudo", "-n", "docker", "ps", "-a", "--format", "{{json .}}")
				var psOut2, psErr2 bytes.Buffer
				psCmd2.Stdout = &psOut2
				psCmd2.Stderr = &psErr2
				if err2 := psCmd2.Run(); err2 == nil {
					err = nil
					psOut = psOut2
					psErr = psErr2
					usedSudo = true
				}
			}
		}

		if err != nil {
			errStr := strings.TrimSpace(psErr.String())
			errLow := strings.ToLower(errStr)
			badge := "Docker (query error)"
			if strings.Contains(errLow, "permission denied") {
				badge = "Docker (no socket access)"
			} else if strings.Contains(errLow, "cannot connect") || strings.Contains(errLow, "is the docker daemon running") {
				badge = "Docker (daemon down)"
			}
			if len(errStr) > 240 {
				errStr = errStr[:240]
			}
			facts = append(facts, map[string]any{
				"probe_slug":    "docker",
				"summary_badge": badge,
				"status":        "warning",
				"data": map[string]any{
					"version":            dver,
					"running_containers": 0,
					"total_containers":   0,
					"error":              errStr,
				},
			})
		} else {
			type stackEntry struct {
				Name    string
				Running int
				Total   int
				Status  string
			}
			containers := []map[string]any{}
			stackMap := map[string]*stackEntry{}
			runningCnt := 0
			stoppedCnt := 0
			dockgeDetected := false

			if st, e := os.Stat("/opt/dockge"); e == nil && st.IsDir() {
				dockgeDetected = true
			}
			if st, e := os.Stat("/docker/dockge"); e == nil && st.IsDir() {
				dockgeDetected = true
			}

			for _, line := range strings.Split(strings.TrimSpace(psOut.String()), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var raw map[string]any
				if json.Unmarshal([]byte(line), &raw) != nil {
					continue
				}
				cname, _ := raw["Names"].(string)
				cimg, _ := raw["Image"].(string)
				cstate, _ := raw["State"].(string)
				cstatus, _ := raw["Status"].(string)
				labelsRaw, _ := raw["Labels"].(string)
				stackName := ""
				for _, pair := range strings.Split(labelsRaw, ",") {
					if strings.HasPrefix(pair, "com.docker.compose.project=") {
						stackName = strings.TrimSpace(strings.TrimPrefix(pair, "com.docker.compose.project="))
						break
					}
				}
				isUp := strings.EqualFold(cstate, "running") || strings.HasPrefix(strings.ToLower(cstatus), "up")
				if isUp {
					runningCnt++
				} else {
					stoppedCnt++
				}
				if stackName != "" {
					se, ok := stackMap[stackName]
					if !ok {
						se = &stackEntry{Name: stackName}
						stackMap[stackName] = se
					}
					se.Total++
					if isUp {
						se.Running++
					}
				}
				if strings.Contains(strings.ToLower(cname+" "+cimg+" "+stackName), "dockge") {
					dockgeDetected = true
				}
				if len(containers) < 100 {
					stateVal := strings.ToLower(cstate)
					if stateVal == "" {
						if isUp {
							stateVal = "running"
						} else {
							stateVal = "exited"
						}
					}
					containers = append(containers, map[string]any{
						"name":   cname,
						"image":  cimg,
						"state":  stateVal,
						"status": cstatus,
						"stack":  stackName,
					})
				}
			}

			var compCmd *exec.Cmd
			if usedSudo {
				compCmd = exec.CommandContext(ctx, "sudo", "-n", "docker", "compose", "ls", "--all", "--format", "json")
			} else {
				compCmd = exec.CommandContext(ctx, "docker", "compose", "ls", "--all", "--format", "json")
			}
			if compOut, cerr := compCmd.Output(); cerr == nil {
				var compList []map[string]any
				if json.Unmarshal(compOut, &compList) == nil {
					for _, item := range compList {
						sname, _ := item["Name"].(string)
						sname = strings.TrimSpace(sname)
						if sname == "" {
							continue
						}
						se, ok := stackMap[sname]
						if !ok {
							se = &stackEntry{Name: sname}
							stackMap[sname] = se
						}
						if st, ok := item["Status"].(string); ok && st != "" {
							se.Status = st
						}
					}
				}
			}

			stackNames := make([]string, 0, len(stackMap))
			for k := range stackMap {
				stackNames = append(stackNames, k)
			}
			sort.Strings(stackNames)
			stacks := make([]map[string]any, 0, len(stackNames))
			for _, k := range stackNames {
				se := stackMap[k]
				st := se.Status
				if st == "" {
					if se.Running > 0 {
						st = fmt.Sprintf("running(%d)", se.Running)
					} else {
						st = "exited"
					}
				}
				stacks = append(stacks, map[string]any{
					"name":    se.Name,
					"running": se.Running,
					"total":   se.Total,
					"status":  st,
				})
			}

			totalCnt := runningCnt + stoppedCnt
			countPart := fmt.Sprintf("%d up", runningCnt)
			if stoppedCnt > 0 {
				countPart = fmt.Sprintf("%d/%d up", runningCnt, totalCnt)
			}
			stackPart := ""
			if len(stacks) == 1 {
				stackPart = " · 1 stack"
			} else if len(stacks) > 1 {
				stackPart = fmt.Sprintf(" · %d stacks", len(stacks))
			}

			facts = append(facts, map[string]any{
				"probe_slug":    "docker",
				"summary_badge": fmt.Sprintf("Docker (%s%s)", countPart, stackPart),
				"status":        "ok",
				"data": map[string]any{
					"version":            dver,
					"dockge":             dockgeDetected,
					"running_containers": runningCnt,
					"stopped_containers": stoppedCnt,
					"total_containers":   totalCnt,
					"stacks":             stacks,
					"containers":         containers,
				},
			})
		}
	}

	if _, err := exec.LookPath("pveversion"); err == nil {
		verOut, _ := exec.CommandContext(ctx, "pveversion").Output()
		pveVer := strings.TrimSpace(string(verOut))
		qmOut, qmErr := runLinuxPriv(ctx, "/usr/sbin/qm", "qm", "list")
		pctOut, pctErr := runLinuxPriv(ctx, "/usr/sbin/pct", "pct", "list")
		if qmErr != nil && pctErr != nil {
			facts = append(facts, map[string]any{
				"probe_slug":    "proxmox",
				"summary_badge": "PVE (needs root/sudo)",
				"status":        "warning",
				"data": map[string]any{
					"version":     pveVer,
					"running_vms": 0,
					"total_vms":   0,
					"running_lxc": 0,
					"total_lxc":   0,
					"guests":      []map[string]any{},
					"error":       qmErr.Error(),
				},
			})
		} else {
			guests := []map[string]any{}
			vmsUp, vmsTotal, lxcUp, lxcTotal := 0, 0, 0, 0
			if qmErr == nil {
				lines := strings.Split(strings.TrimSpace(qmOut), "\n")
				for i := 1; i < len(lines); i++ {
					f := strings.Fields(lines[i])
					if len(f) >= 3 {
						if id, err := strconv.Atoi(f[0]); err == nil {
							st := strings.ToLower(f[2])
							vmsTotal++
							if st == "running" {
								vmsUp++
							}
							mem := 0
							if len(f) > 3 {
								mem, _ = strconv.Atoi(f[3])
							}
							disk := ""
							if len(f) > 4 {
								disk = f[4]
							}
							guests = append(guests, map[string]any{
								"vmid": id, "name": f[1], "type": "qemu", "status": st, "mem_mb": mem, "disk_gb": disk,
							})
						}
					}
				}
			}
			if pctErr == nil {
				lines := strings.Split(strings.TrimSpace(pctOut), "\n")
				for i := 1; i < len(lines); i++ {
					f := strings.Fields(lines[i])
					if len(f) >= 3 {
						if id, err := strconv.Atoi(f[0]); err == nil {
							st := strings.ToLower(f[1])
							lxcTotal++
							if st == "running" {
								lxcUp++
							}
							guests = append(guests, map[string]any{
								"vmid": id, "name": f[len(f)-1], "type": "lxc", "status": st, "mem_mb": 0, "disk_gb": "",
							})
						}
					}
				}
			}
			sort.Slice(guests, func(i, j int) bool {
				return guests[i]["vmid"].(int) < guests[j]["vmid"].(int)
			})
			vmPart := fmt.Sprintf("%d VM", vmsUp)
			if vmsTotal != vmsUp {
				vmPart = fmt.Sprintf("%d/%d VM", vmsUp, vmsTotal)
			}
			lxcPart := fmt.Sprintf("%d LXC", lxcUp)
			if lxcTotal != lxcUp {
				lxcPart = fmt.Sprintf("%d/%d LXC", lxcUp, lxcTotal)
			}
			facts = append(facts, map[string]any{
				"probe_slug":    "proxmox",
				"summary_badge": fmt.Sprintf("PVE (%s · %s)", vmPart, lxcPart),
				"status":        "ok",
				"data": map[string]any{
					"version":     pveVer,
					"running_vms": vmsUp,
					"total_vms":   vmsTotal,
					"running_lxc": lxcUp,
					"total_lxc":   lxcTotal,
					"guests":      guests,
				},
			})
		}
	}

	if zpOut, zpErr := runLinuxPriv(ctx, "/usr/sbin/zpool", "zpool", "list", "-H", "-o", "name,size,alloc,free,cap,health"); zpErr == nil && strings.TrimSpace(zpOut) != "" {
		pools := []map[string]any{}
		degraded := false
		for _, ln := range strings.Split(strings.TrimSpace(zpOut), "\n") {
			p := strings.Split(ln, "\t")
			if len(p) >= 6 {
				if strings.ToUpper(p[5]) != "ONLINE" {
					degraded = true
				}
				pools = append(pools, map[string]any{
					"name": p[0], "size": p[1], "alloc": p[2], "free": p[3], "cap": p[4], "health": p[5],
				})
			}
		}
		if len(pools) > 0 {
			st := "ok"
			hl := "ONLINE"
			if degraded {
				st = "warning"
				hl = "DEGRADED"
			}
			plural := "s"
			if len(pools) == 1 {
				plural = ""
			}
			facts = append(facts, map[string]any{
				"probe_slug":    "zfs",
				"summary_badge": fmt.Sprintf("ZFS (%d pool%s · %s)", len(pools), plural, hl),
				"status":        st,
				"data":          map[string]any{"pools": pools},
			})
		}
	}

	return facts
}

func runLinuxPriv(ctx context.Context, absPath string, fallbackBin string, args ...string) (string, error) {
	bin := absPath
	if _, err := os.Stat(bin); err != nil {
		found, lerr := exec.LookPath(fallbackBin)
		if lerr != nil {
			return "", lerr
		}
		bin = found
	}
	var out, errBuf bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err == nil {
		return out.String(), nil
	}
	if os.Geteuid() != 0 {
		if sudoPath, serr := exec.LookPath("sudo"); serr == nil {
			sudoArgs := append([]string{"-n", bin}, args...)
			var out2, errBuf2 bytes.Buffer
			cmd2 := exec.CommandContext(ctx, sudoPath, sudoArgs...)
			cmd2.Stdout = &out2
			cmd2.Stderr = &errBuf2
			if err2 := cmd2.Run(); err2 == nil {
				return out2.String(), nil
			} else if msg := strings.TrimSpace(errBuf2.String()); msg != "" {
				return "", fmt.Errorf("%s", msg)
			}
		}
	}
	if msg := strings.TrimSpace(errBuf.String()); msg != "" {
		return "", fmt.Errorf("%s", msg)
	}
	return "", fmt.Errorf("%s failed", fallbackBin)
}
