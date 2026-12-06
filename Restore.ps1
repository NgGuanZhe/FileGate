# FileGate Restore - puts a quarantined file back where it came from.
# Run from an ELEVATED PowerShell:
#   cd C:\Tools\FileGate ; .\Restore.ps1 -File "C:\Tools\FileGate\Quarantine\<sha8>_<name>.quarantined"
# All paths are read from the sidecar JSON as DATA and used with -LiteralPath.
# Nothing here is ever pasted from a log line, so filenames cannot inject code.
# The original path, hash, and quarantine reason are shown before the move.

#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)]
    [string]$File
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (right-click -> Run as administrator).' -ForegroundColor Red; exit 1 }
if (-not (Test-Path -LiteralPath $File)) { Write-Host "Quarantined file not found: $File" -ForegroundColor Red; exit 1 }

$sidecar = "$File.json"
if (-not (Test-Path -LiteralPath $sidecar)) {
    Write-Host "Sidecar metadata not found: $sidecar" -ForegroundColor Red
    Write-Host 'The file can still be restored by hand: icacls "<file>" /grant "Administrators:(F)" then move it where you want it.'
    exit 1
}

$meta = Get-Content -LiteralPath $sidecar -Raw | ConvertFrom-Json
$dest = [string]$meta.originalPath

Write-Host "File:          $File"
Write-Host "Original path: $dest"
Write-Host "Quarantined:   $($meta.quarantinedTime)  because: $($meta.reason)"
Write-Host "SHA-256:       $($meta.sha256)"
Write-Host ''
$ans = Read-Host "Restore this file to its original path? [y/N]"
if ($ans -ne 'y' -and $ans -ne 'Y') { Write-Host 'Cancelled - nothing changed.'; exit 0 }

# grant the current admin full control on the file (it is admins-only + owned by Administrators)
& icacls.exe $File /grant "*S-1-5-32-544:(F)" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "icacls failed (exit $LASTEXITCODE)." -ForegroundColor Red; exit 1 }

$parent = Split-Path -Parent $dest
if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
Move-Item -LiteralPath $File -Destination $dest -Force
# the file still carries the quarantine lock (admins-only, owned by Administrators): give it back
# to the restoring user and re-inherit the destination folder's normal permissions (re-review S3)
& icacls.exe $dest /setowner "$env:USERDOMAIN\$env:USERNAME" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "WARN: could not set owner on $dest (exit $LASTEXITCODE)" -ForegroundColor Yellow }
& icacls.exe $dest /reset | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "WARN: could not reset permissions on $dest (exit $LASTEXITCODE) - run: icacls `"<path>`" /reset" -ForegroundColor Yellow }
Remove-Item -LiteralPath $sidecar -Force -ErrorAction SilentlyContinue
Write-Host "Restored: $dest" -ForegroundColor Green
Write-Host 'Reminder: this file was quarantined as suspicious. Scan it before running it.'
