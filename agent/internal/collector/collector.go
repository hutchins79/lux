package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Collect gathers normalized host inventory matching Lux's server schema.
func Collect(ctx context.Context) (map[string]any, error) {
	hostname, _ := os.Hostname()
	if runtime.GOOS == "windows" {
		return collectWindows(ctx, hostname)
	}
	return collectLinux(ctx, hostname)
}

func collectWindows(ctx context.Context, hostname string) (map[string]any, error) {
	ps := `
$ErrorActionPreference='SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$dv = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
$bld = if ($cv.UBR -ne $null) { "$($cv.CurrentBuild).$($cv.UBR)" } else { "$($cv.CurrentBuild)" }
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  $u = if ($_.Size -gt 0) { [int][math]::Round((($_.Size - $_.FreeSpace)/$_.Size)*100) } else { 0 }
  [ordered]@{ mount=$_.DeviceID; label=$_.VolumeName; total_gb=[math]::Round($_.Size/1GB,2); free_gb=[math]::Round($_.FreeSpace/1GB,2); used_pct=$u }
})
$reb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$sw = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object {$_.DisplayName} | Sort-Object DisplayName -Unique | ForEach-Object {
  [ordered]@{ name=[string]$_.DisplayName; version=[string]$_.DisplayVersion; publisher=[string]$_.Publisher; install_date=[string]$_.InstallDate }
})
$facts = @()
$qb = @($sw | Where-Object { $_.name -like '*QuickBooks*' -and $_.name -notlike '*Tool Hub*' })
if ($qb.Count -gt 0) {
  $facts += [ordered]@{ probe_slug='qbd'; summary_badge="QBD $($qb[0].version)"; status='ok'; data=[ordered]@{ edition=$qb[0].name; version=$qb[0].version } }
}
[ordered]@{
  os_family='windows'
  hostname=$env:COMPUTERNAME
  domain_or_workgroup=if ($cs.PartOfDomain) { "DOMAIN:$($cs.Domain)" } else { "WORKGROUP:$($cs.Workgroup)" }
  os_version_summary="$($os.Caption) $dv ($bld)".Trim()
  uptime_seconds=[int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
  os_info=[ordered]@{ caption=$os.Caption; display_version=$dv; build=$bld }
  hardware_info=[ordered]@{ cpu_cores=[int]$env:NUMBER_OF_PROCESSORS; ram_total_mb=[int][math]::Round($cs.TotalPhysicalMemory/1MB); disks=$disks }
  reboot_required=[bool]$reb
  pending_updates=@()
  installed_software=$sw
  facts=$facts
} | ConvertTo-Json -Depth 6 -Compress
`
	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil {
		var parsed map[string]any
		if json.Unmarshal(bytes.TrimSpace(out.Bytes()), &parsed) == nil {
			return parsed, nil
		}
	}
	return fallbackPayload("windows", hostname), nil
}

func collectLinux(ctx context.Context, hostname string) (map[string]any, error) {
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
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
	_, err := os.Stat("/var/run/reboot-required")
	rebootReq := err == nil

	return map[string]any{
		"os_family":           "linux",
		"hostname":            strings.Split(hostname, ".")[0],
		"domain_or_workgroup": "linux",
		"os_version_summary":  pretty + " (" + kernel + ")",
		"uptime_seconds":      0,
		"os_info":             map[string]any{"caption": pretty, "kernel": kernel, "architecture": runtime.GOARCH},
		"hardware_info":       map[string]any{"cpu_cores": runtime.NumCPU(), "disks": []any{}},
		"reboot_required":     rebootReq,
		"pending_updates":     []any{},
		"installed_software":  []any{},
		"facts":               []any{},
	}, nil
}

func fallbackPayload(osFam, hostname string) map[string]any {
	return map[string]any{
		"os_family":           osFam,
		"hostname":            hostname,
		"domain_or_workgroup": "",
		"os_version_summary":  runtime.GOOS + "/" + runtime.GOARCH,
		"reboot_required":     false,
		"pending_updates":     []any{},
		"installed_software":  []any{},
		"facts":               []any{},
	}
}
