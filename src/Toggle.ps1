# FileGate On-Off - Start menu switch. ON -> turns the watcher off and keeps it off across restarts.
# OFF -> turns it back on. Sysmon keeps recording while off; when turned back on, the watcher
# catches up and checks every file created in the meantime (nothing slips through a pause).

#Requires -Version 5.1
# Elevated: never auto-load modules from user-writable dirs (see Watcher.ps1)
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit 0
}

$offMarker = Join-Path $env:ProgramFiles 'FileGate\Logs\turned-off.txt'   # tells the app/tray "off by you", not crashed
$task = Get-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host 'FileGate is not installed (no watcher task). Run Install.cmd.' -ForegroundColor Red
} elseif ($task.State -eq 'Disabled') {
    Enable-ScheduledTask -TaskName 'FileGate' | Out-Null
    # the watcher deletes the marker itself as it starts: deleting it here first would flash "not running"
    Start-ScheduledTask -TaskName 'FileGate'
    Write-Host 'FileGate is ON again.' -ForegroundColor Green
    Write-Host 'It will now check any files created while it was off.'
} else {
    Write-Host 'FileGate is ON. Turning it off stops all file checks until you turn it back on (also after restarts).' -ForegroundColor Yellow
    if ((Read-Host 'Turn FileGate OFF? [y/N]') -match '^[yY]$') {
        # marker BEFORE stopping: the tray (checks every 2 s) then goes straight to "turned off",
        # never via a "not running" alarm
        Set-Content -LiteralPath $offMarker -Value (Get-Date -Format o) -ErrorAction SilentlyContinue
        Stop-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue
        Disable-ScheduledTask -TaskName 'FileGate' | Out-Null
        Write-Host 'FileGate is OFF. Click "FileGate On-Off" again to turn it back on.' -ForegroundColor Yellow
    } else { Write-Host 'Nothing changed - FileGate stays on.' }
}
Read-Host 'Press Enter to close' | Out-Null
