# FileGate Uninstall - removes the watcher task, Sysmon, the Defender exclusion, the Start menu
# entry, the Apps & Features entry and C:\Program Files\FileGate (quarantined files included).
# Started from Settings -> Apps -> FileGate -> Uninstall, or run it elevated.

#Requires -Version 5.1
# Elevated: never auto-load modules from user-writable dirs (see Watcher.ps1)
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # Settings -> Apps starts this unelevated (powershell.exe is asInvoker): re-launch with the admin prompt
    Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

$Root = Join-Path $env:ProgramFiles 'FileGate'
Write-Host "This removes FileGate, Sysmon and everything in $Root - including quarantined files and logs." -ForegroundColor Yellow
if ((Read-Host 'Uninstall FileGate? [y/N]') -notmatch '^[yY]$') { Write-Host 'Cancelled - nothing changed.'; exit 0 }

if (Get-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'FileGate' -Confirm:$false
    Write-Host 'Watcher task removed.'
}
# undo only what FileGate itself added (Setup leaves these markers)
$sysmon = Join-Path $Root 'bin\Sysmon64.exe'
if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $sysmon)) {
    if (Test-Path -LiteralPath (Join-Path $Root '.sysmon-installed-by-filegate')) {
        & $sysmon -u force 2>$null | Out-Null
        Write-Host 'Sysmon removed.'
    } else { Write-Host 'Sysmon was installed before FileGate - left installed (its config is still FileGate''s; restore your own).' -ForegroundColor Yellow }
}
if (Test-Path -LiteralPath (Join-Path $Root '.defender-exclusion-by-filegate')) {
    try { Remove-MpPreference -ExclusionPath (Join-Path $Root 'Quarantine') -ErrorAction Stop; Write-Host 'Defender exclusion removed.' } catch { }
}
Remove-Item -LiteralPath "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FileGate.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FileGate On-Off.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\FileGate Tray.lnk" -Force -ErrorAction SilentlyContinue   # older installs
if (Get-ScheduledTask -TaskName 'FileGate Tray' -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName 'FileGate Tray' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'FileGate Tray' -Confirm:$false
}
# close any running tray icons (they'd show red forever otherwise)
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*-File*`"$Root\FileGate-UI.ps1`" -Tray*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FileGate' -Recurse -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2   # let the stopped watcher release its files
Set-Location $env:SystemRoot   # never sit inside the folder being deleted
Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $Root) { Write-Host "Some files in $Root could not be removed (in use?) - delete the folder after a restart." -ForegroundColor Yellow }
else { Write-Host 'FileGate uninstalled.' -ForegroundColor Green }
Read-Host 'Press Enter to close'
