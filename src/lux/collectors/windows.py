"""Windows PowerShell inventory & QuickBooks Desktop (QBD) custom fact collector."""

from __future__ import annotations

WINDOWS_INVENTORY_PS1 = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$displayVer = if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId }
$buildStr = if ($cv.UBR -ne $null) { "$($cv.CurrentBuild).$($cv.UBR)" } else { "$($cv.CurrentBuild)" }
$osSummary = "$($os.Caption) $displayVer ($buildStr)".Trim()
$uptimeSec = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds

$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $total = [math]::Round($_.Size / 1GB, 2)
    $free = [math]::Round($_.FreeSpace / 1GB, 2)
    $usedPct = if ($_.Size -gt 0) { [int][math]::Round((($_.Size - $_.FreeSpace) / $_.Size) * 100) } else { 0 }
    [ordered]@{
        mount = $_.DeviceID
        label = $_.VolumeName
        total_gb = $total
        free_gb = $free
        used_pct = $usedPct
    }
})

$rebootRequired = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rebootRequired = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $rebootRequired = $true }
$pfro = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations
if ($pfro.PendingFileRenameOperations) { $rebootRequired = $true }

$pendingUpdates = @()
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $false
    $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $res.Updates) {
        $kbs = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
        $pendingUpdates += [ordered]@{
            id = if ($kbs.Count -gt 0) { $kbs[0] } else { $u.Identity.UpdateID }
            title = $u.Title
            severity = if ($u.MsrcSeverity) { $u.MsrcSeverity } else { 'Normal' }
            reboot_required = [bool]$u.RebootRequired
        }
    }
} catch {
    # Offline WUA cache unavailable; leave empty without failing inventory
}

$uninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$software = @(Get-ItemProperty $uninstallPaths | Where-Object { $_.DisplayName } | Sort-Object DisplayName -Unique | ForEach-Object {
    [ordered]@{
        name = [string]$_.DisplayName
        version = [string]$_.DisplayVersion
        publisher = [string]$_.Publisher
        install_date = [string]$_.InstallDate
    }
})

# Built-in QuickBooks Desktop (QBD) custom fact probe
$facts = @()
$qbApps = @($software | Where-Object { $_.name -like '*QuickBooks*' -and $_.name -notlike '*Tool Hub*' })
if ($qbApps.Count -gt 0) {
    $primaryQb = $qbApps[0]
    $rLevel = ''
    $intuitKeys = @(
        'HKLM:\SOFTWARE\Intuit\QuickBooks*',
        'HKLM:\SOFTWARE\WOW6432Node\Intuit\QuickBooks*'
    )
    foreach ($kp in $intuitKeys) {
        $found = Get-ItemProperty $kp -ErrorAction SilentlyContinue
        foreach ($item in $found) {
            if ($item.ReleaseLevel) { $rLevel = [string]$item.ReleaseLevel }
            elseif ($item.Version -and -not $rLevel) { $rLevel = [string]$item.Version }
        }
    }
    if (-not $rLevel -and $primaryQb.version -match 'R\d+') { $rLevel = $Matches[0] }
    $qbServices = @(Get-Service -Name 'QBCFMonitorService','QBDBMgrN*' -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ name = $_.Name; status = [string]$_.Status }
    })
    $qbRunning = @(Get-Process -Name 'QBW32','QBW' -ErrorAction SilentlyContinue).Count -gt 0
    $defExclusions = @()
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $defExclusions = @($mp.ExclusionPath | Where-Object { $_ -like '*Intuit*' -or $_ -like '*QuickBooks*' })
    } catch {}
    $badge = if ($rLevel) { "QBD $($primaryQb.version) $rLevel".Trim() } else { "QBD $($primaryQb.version)".Trim() }
    $qbdStatus = if ($defExclusions.Count -eq 0) { 'warning' } else { 'ok' }
    $facts += [ordered]@{
        probe_slug = 'qbd'
        summary_badge = $badge
        status = $qbdStatus
        data = [ordered]@{
            edition = $primaryQb.name
            version = $primaryQb.version
            release_level = $rLevel
            services = $qbServices
            user_session_active = $qbRunning
            defender_exclusions = $defExclusions
            defender_exclusions_ok = ($defExclusions.Count -gt 0)
        }
    }
}

$payload = [ordered]@{
    os_family = 'windows'
    hostname = $env:COMPUTERNAME
    domain_or_workgroup = if ($cs.PartOfDomain) { "DOMAIN:$($cs.Domain)" } else { "WORKGROUP:$($cs.Workgroup)" }
    os_version_summary = $osSummary
    uptime_seconds = $uptimeSec
    os_info = [ordered]@{
        caption = $os.Caption
        display_version = $displayVer
        build = $buildStr
        architecture = $os.OSArchitecture
        last_boot = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    }
    hardware_info = [ordered]@{
        cpu_model = if ($cpu) { $cpu.Name.Trim() } else { 'Unknown' }
        cpu_cores = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
        ram_total_mb = [int][math]::Round($cs.TotalPhysicalMemory / 1MB)
        ram_free_mb = [int][math]::Round($os.FreePhysicalMemory / 1KB)
        disks = $disks
    }
    reboot_required = $rebootRequired
    pending_updates = $pendingUpdates
    installed_software = $software
    facts = $facts
}

$payload | ConvertTo-Json -Depth 6 -Compress
"""
