package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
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

	pending := []map[string]any{}
	if _, err := exec.LookPath("apt"); err == nil {
		if out, err := exec.CommandContext(tctx, "/bin/sh", "-c", "apt list --upgradable 2>/dev/null | tail -n +2").Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if strings.Contains(line, "/") {
					name := strings.SplitN(line, "/", 2)[0]
					pending = append(pending, map[string]any{"id": name, "title": strings.TrimSpace(line), "severity": "Normal", "reboot_required": false})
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
		"hardware_info":       map[string]any{"cpu_cores": runtime.NumCPU(), "disks": disks},
		"reboot_required":     rebootReq,
		"pending_updates":     pending,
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
