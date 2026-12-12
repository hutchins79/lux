"""Windows PowerShell inventory & QuickBooks Desktop (QBD) custom fact collector."""

from __future__ import annotations

WINDOWS_INVENTORY_PS1 = r"""
$ErrorActionPreference = 'SilentlyContinue'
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
$lastUser = if ($cs.UserName) { [string]$cs.UserName } else { '' }
if (-not $lastUser) {
    try { $lastUser = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -Name LastLoggedOnUser).LastLoggedOnUser } catch {}
}

# Security & health posture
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

$rebootReasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $rebootReasons += 'CBS:RebootPending' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress') { $rebootReasons += 'CBS:RebootInProgress' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $rebootReasons += 'WindowsUpdate:RebootRequired' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\PostRebootReporting') { $rebootReasons += 'WindowsUpdate:PostRebootReporting' }
$rebootRequired = ($rebootReasons.Count -gt 0)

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
        reboot_reasons = $rebootReasons
    }
    hardware_info = [ordered]@{
        cpu_model = if ($cpu) { $cpu.Name.Trim() } else { 'Unknown' }
        cpu_cores = if ($cpu) { [int]$cpu.NumberOfLogicalProcessors } else { 0 }
        ram_total_mb = [int][math]::Round($cs.TotalPhysicalMemory / 1MB)
        ram_free_mb = [int][math]::Round($os.FreePhysicalMemory / 1KB)
        manufacturer = if ($cs.Manufacturer) { $cs.Manufacturer.Trim() } else { '' }
        model = if ($cs.Model) { $cs.Model.Trim() } else { '' }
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
    reboot_required = $rebootRequired
    pending_updates = $pendingUpdates
    installed_software = $software
    facts = $facts
}

$payload | ConvertTo-Json -Depth 6 -Compress
"""
