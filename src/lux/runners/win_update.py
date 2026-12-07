"""Windows Update runner with ephemeral NT AUTHORITY\\SYSTEM trampoline and USO UI refresh."""

from __future__ import annotations

import re


def build_windows_update_script(
    run_id: str,
    *,
    use_trampoline: bool = True,
    uso_refresh: bool = True,
    reboot_policy: str = "never",  # never | if_required
    exclude_kbs: list[str] | None = None,
) -> str:
    """Build a deterministic Windows Update PowerShell script.

    When invoked over OpenSSH (`use_trampoline=True`), wraps WUA COM calls inside a
    self-cleaning NT AUTHORITY\\SYSTEM Scheduled Task to bypass remote token E_ACCESSDENIED.
    When invoked natively by `lux-agent` running as LocalSystem (`use_trampoline=False`),
    executes directly in the local SYSTEM context.
    """
    safe_run = re.sub(r"[^a-zA-Z0-9_-]", "", run_id)[:24] or "adhoc"
    excluded_array = ",".join(f"'{kb.strip().upper()}'" for kb in (exclude_kbs or []) if kb.strip())
    uso_flag = "$true" if uso_refresh else "$false"
    reboot_flag = "$true" if reboot_policy == "if_required" else "$false"

    inner_ps = f"""
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$runDir = 'C:\\ProgramData\\Lux\\runs\\{safe_run}'
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$logFile = Join-Path $runDir 'output.log'
$doneFile = Join-Path $runDir 'done.flag'
$excludeKbs = @({excluded_array})

function Write-LuxLog([string]$msg) {{
    $ts = (Get-Date).ToUniversalTime().ToString('HH:mm:ss')
    $line = "[$ts] $msg"
    Add-Content -Path $logFile -Value $line -Encoding utf8
    Write-Output $line
}}

try {{
    Write-LuxLog 'Starting Windows Update search (WUA COM API)...'
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl

    foreach ($u in $result.Updates) {{
        $kbs = @($u.KBArticleIDs | ForEach-Object {{ "KB$_".ToUpper() }})
        $skip = $false
        foreach ($kb in $kbs) {{ if ($excludeKbs -contains $kb) {{ $skip = $true }} }}
        if ($skip) {{
            Write-LuxLog "Skipping excluded update: $($u.Title)"
            continue
        }}
        if ($u.EulaAccepted -eq $false) {{ $u.AcceptEula() }}
        [void]$toInstall.Add($u)
        Write-LuxLog "Queued: $($u.Title)"
    }}

    if ($toInstall.Count -eq 0) {{
        Write-LuxLog 'Zero pending updates found.'
    }} else {{
        Write-LuxLog "Downloading $($toInstall.Count) update(s)..."
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $toInstall
        $dlRes = $downloader.Download()
        Write-LuxLog "Download result code: $($dlRes.ResultCode)"

        Write-LuxLog "Installing $($toInstall.Count) update(s)..."
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $toInstall
        $instRes = $installer.Install()
        Write-LuxLog "Install result code: $($instRes.ResultCode) | RebootRequired=$($instRes.RebootRequired)"
    }}

    if ({uso_flag}) {{
        Write-LuxLog 'Triggering USO UI refresh so Windows Update Settings reflects current state...'
        $uso = "$env:SystemRoot\\System32\\UsoClient.exe"
        if (Test-Path $uso) {{
            Start-Process -FilePath $uso -ArgumentList 'RefreshSettings' -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
            Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3
        }}
    }}

    $rebootPending = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or
                     (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')
    Write-LuxLog "LUX_REBOOT_REQUIRED=$rebootPending"
    if ($rebootPending -and {reboot_flag}) {{
        Write-LuxLog 'Reboot policy=if_required; scheduling controlled restart in 15s...'
        shutdown.exe /r /t 15 /c "Lux scheduled maintenance reboot"
    }}
    Set-Content -Path $doneFile -Value '0' -Encoding ascii
}} catch {{
    Write-LuxLog "ERROR: $($_.Exception.Message)"
    Set-Content -Path $doneFile -Value '1' -Encoding ascii
    exit 1
}}
"""

    if not use_trampoline:
        return inner_ps

    # Escape single quotes inside here-string safely by Base64-encoding the inner runner
    import base64

    inner_b64 = base64.b64encode(inner_ps.encode("utf-8")).decode("ascii")
    return f"""
$ErrorActionPreference = 'Stop'
$runDir = 'C:\\ProgramData\\Lux\\runs\\{safe_run}'
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$scriptPath = Join-Path $runDir 'run-wu.ps1'
$logFile = Join-Path $runDir 'output.log'
$doneFile = Join-Path $runDir 'done.flag'
Remove-Item -Path $logFile,$doneFile -Force -ErrorAction SilentlyContinue

[System.IO.File]::WriteAllBytes($scriptPath, [System.Convert]::FromBase64String('{inner_b64}'))

$taskName = 'Lux_WU_{safe_run}'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`""
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName

$offset = 0
$deadline = (Get-Date).AddMinutes(45)
try {{
    while (-not (Test-Path $doneFile) -and (Get-Date) -lt $deadline) {{
        if (Test-Path $logFile) {{
            $lines = @(Get-Content -Path $logFile -Encoding utf8)
            if ($lines.Count -gt $offset) {{
                $lines[$offset..($lines.Count - 1)] | ForEach-Object {{ Write-Output $_ }}
                $offset = $lines.Count
            }}
        }}
        Start-Sleep -Seconds 2
    }}
    if (Test-Path $logFile) {{
        $lines = @(Get-Content -Path $logFile -Encoding utf8)
        if ($lines.Count -gt $offset) {{
            $lines[$offset..($lines.Count - 1)] | ForEach-Object {{ Write-Output $_ }}
        }}
    }}
    $exitCode = if (Test-Path $doneFile) {{ [int](Get-Content $doneFile -Raw).Trim() }} else {{ 124 }}
}} finally {{
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}}
exit $exitCode
"""
