# FileGate Restore - releases a quarantined file back to you.
# Run from an ELEVATED PowerShell:
#   cd C:\Tools\FileGate ; .\Restore.ps1            # pick from a numbered list
#   .\Restore.ps1 -File <path-to-.quarantined>      # or name one directly
#
# Safety model: the elevated step NEVER writes outside the admin-only FileGate folder.
# The file is unlocked into C:\Tools\FileGate\Restored\ (you get read access there) and
# YOU copy it to wherever you want from a normal, unelevated window. An elevated move
# straight back to the original path could be redirected by a junction planted in a
# user-owned folder (e.g. Downloads\x -> C:\Program Files\Vendor) - see docs review.
# Sidecar paths are read as DATA; nothing is ever pasted into a shell.

#Requires -Version 5.1
param([string]$File)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (right-click -> Run as administrator).' -ForegroundColor Red; exit 1 }

$Root       = Split-Path -Parent $MyInvocation.MyCommand.Path
$QuarDir    = Join-Path $Root 'Quarantine'
$RestoreDir = Join-Path $Root 'Restored'

# ---------------------------------------------------------------- pick a file
if (-not $File) {
    $items = @(Get-ChildItem -LiteralPath $QuarDir -Filter '*.quarantined' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($items.Count -eq 0) { Write-Host 'Quarantine is empty - nothing to restore.'; exit 0 }
    for ($i = 0; $i -lt $items.Count; $i++) {
        $reason = ''
        try { $reason = (Get-Content -LiteralPath ($items[$i].FullName + '.json') -Raw | ConvertFrom-Json).reason } catch { }
        Write-Host ("[{0}] {1:yyyy-MM-dd HH:mm}  {2}" -f ($i + 1), $items[$i].LastWriteTime, $items[$i].Name)
        if ($reason) { Write-Host "      $reason" -ForegroundColor DarkGray }
    }
    $pick = Read-Host 'Number to restore (Enter to cancel)'
    if (-not $pick) { Write-Host 'Cancelled - nothing changed.'; exit 0 }
    $n = 0
    if (-not [int]::TryParse($pick, [ref]$n) -or $n -lt 1 -or $n -gt $items.Count) { Write-Host 'Not a number from the list.' -ForegroundColor Red; exit 1 }
    $File = $items[$n - 1].FullName
}
if (-not (Test-Path -LiteralPath $File)) { Write-Host "Quarantined file not found: $File" -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- read metadata
$sidecar = "$File.json"
$meta = $null
if (Test-Path -LiteralPath $sidecar) { $meta = Get-Content -LiteralPath $sidecar -Raw | ConvertFrom-Json }
$origPath = if ($meta) { [string]$meta.originalPath } else { '' }
# leaf only - the original FOLDER is never used for writing; Split-Path -Leaf cannot yield '..' or '\'
$leaf = if ($origPath) { Split-Path $origPath -Leaf } else { (Split-Path $File -Leaf) -replace '\.quarantined$', '' }

Write-Host ''
Write-Host "File:        $File"
if ($meta) {
    Write-Host "Came from:   $origPath"
    Write-Host "Quarantined: $($meta.quarantinedTime)  because: $($meta.reason)"
    Write-Host "SHA-256:     $($meta.sha256)"
} else { Write-Host 'No sidecar metadata - original location unknown.' -ForegroundColor Yellow }
Write-Host ''
$ans = Read-Host "Release this file to $RestoreDir ? [y/N]"
if ($ans -ne 'y' -and $ans -ne 'Y') { Write-Host 'Cancelled - nothing changed.'; exit 0 }

# ---------------------------------------------------------------- release (admin-only tree only)
# Restored\ inherits Admins+SYSTEM from the root; add read+execute for the user running this.
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (-not (Test-Path -LiteralPath $RestoreDir)) { New-Item -ItemType Directory -Path $RestoreDir | Out-Null }
& icacls.exe $RestoreDir /grant "*${userSid}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "icacls on $RestoreDir failed (exit $LASTEXITCODE)." -ForegroundColor Red; exit 1 }

$dest = Join-Path $RestoreDir $leaf
if (Test-Path -LiteralPath $dest) {
    $dest = Join-Path $RestoreDir ((Get-Date -Format 'yyyyMMddHHmmss') + '_' + $leaf)   # never overwrite
}
Move-Item -LiteralPath $File -Destination $dest
# drop the quarantine lock: re-inherit Restored\'s ACL (Admins+SYSTEM full, you read+execute)
& icacls.exe $dest /reset | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "WARN: could not reset permissions on the released file (exit $LASTEXITCODE)." -ForegroundColor Yellow }
Remove-Item -LiteralPath $sidecar -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host "Released to: $dest" -ForegroundColor Green
Write-Host 'Next, from a NORMAL (not admin) window or File Explorer, copy it where you want it:'
Write-Host "  explorer `"$RestoreDir`"" -ForegroundColor Cyan
if ($origPath) { Write-Host "  (it came from: $(Split-Path $origPath -Parent))" }
Write-Host 'FileGate will not re-quarantine it: its verdict is cached by hash.'
Write-Host 'Reminder: this file was flagged as suspicious. Only keep it if you trust it.'
