# FileGate Restore - releases a quarantined file back to you.
# Run from an ELEVATED PowerShell:
#   & "$env:ProgramFiles\FileGate\Restore.ps1"                 # pick from a numbered list
#   & "$env:ProgramFiles\FileGate\Restore.ps1" -File <path>     # or name one directly
#   Restore.ps1 -Id <16 hex>[,<16 hex>...] -Yes           # the app's Restore button (UAC prompt = the confirmation)
#   Restore.ps1 -Id <16 hex>[,...] -Delete -Yes           # the app's Delete button: PERMANENTLY deletes, no release
#
# Safety model: the elevated step NEVER writes outside the admin-only FileGate folder.
# The file is unlocked into <install>\Restored\ (readable by users) and YOU copy it to
# wherever you want from a normal, unelevated window. An elevated move straight back to
# the original path could be redirected by a junction planted in a user-owned folder
# (e.g. Downloads\x -> C:\Program Files\Vendor).
# The file's hash is added to allowlist.json so FileGate does not quarantine your copy again.
# Sidecar paths are read as DATA; nothing is ever pasted into a shell.

#Requires -Version 5.1
param([string]$File, [string]$Id, [switch]$Yes, [switch]$Delete)
# Elevated: never auto-load modules from user-writable dirs. PS puts Documents\WindowsPowerShell\Modules
# FIRST in PSModulePath, so a planted module named like ConfigDefender would run as admin.
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (right-click -> Run as administrator).' -ForegroundColor Red; exit 1 }

function Get-QuarId([string]$name) {
    # id the app passes to Restore.ps1: 16 hex chars of SHA-256 over the quarantined FILE NAME.
    # Unique per entry (two copies of one file share a content-hash prefix), and pure hex on a command line.
    $b = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($name.ToLower()))
    return (-join ($b[0..7] | ForEach-Object { $_.ToString('x2') }))
}

$Root       = Split-Path -Parent $MyInvocation.MyCommand.Path
$QuarDir    = Join-Path $Root 'Quarantine'
$RestoreDir = Join-Path $Root 'Restored'

function Remove-FromStatus([string]$quarName) {
    # drop it from the app's status.json now (the watcher only rewrites it every 30 s)
    $stPath = Join-Path $Root 'Logs\status.json'
    try {
        $st = Get-Content -LiteralPath $stPath -Raw | ConvertFrom-Json
        $rid = Get-QuarId $quarName
        $st.quarantine = @($st.quarantine | Where-Object { $_.id -ne $rid })
        # temp file + replace (own temp name - the watcher uses status.json.tmp): the app never reads half a file
        $tmp = $stPath + '.restore.tmp'
        $st | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmp -Encoding UTF8
        # one-step swap: readers see the old file or the new one, never none. The app/tray read it every
        # few seconds and a read in progress blocks the swap: retry briefly
        for ($i = 0; $i -lt 10; $i++) {
            try { [IO.File]::Replace($tmp, $stPath, [NullString]::Value); break } catch { Start-Sleep -Milliseconds 100 }
        }
    } catch { }
    if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }   # gave up: the watcher rewrites it within 30 s
}

function Add-Activity($entry) {
    # same daily JSONL the watcher writes; shown in the app's Activity tab
    try {
        $line = [ordered]@{ ts = (Get-Date).ToUniversalTime().ToString('o'); level = 'info' }
        foreach ($k in $entry.Keys) { $line[$k] = $entry[$k] }
        $line | ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $Root ('Logs\filegate-{0:yyyyMMdd}.jsonl' -f (Get-Date))) -Encoding UTF8
    } catch { Write-Host 'WARN: could not write the activity log entry.' -ForegroundColor Yellow }
}

# several ids (the app's multi-select): each is handled by its own run of this script, already
# elevated - one UAC prompt for all. Every id is validated before anything happens.
$ids = @(if ($Id) { $Id -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } })
foreach ($i in $ids) { if ($i -notmatch '^[0-9a-f]{16}$') { Write-Host "Bad id: $i" -ForegroundColor Red; exit 1 } }
if ($ids.Count -gt 1) {
    $failed = 0
    foreach ($i in $ids) {
        $global:LASTEXITCODE = 0
        try { & $PSCommandPath -Id $i -Yes:$Yes -Delete:$Delete; if ($LASTEXITCODE -ne 0) { $failed++ } }
        catch { Write-Host "Failed for id $i : $($_.Exception.Message)" -ForegroundColor Red; $failed++ }
    }
    Write-Host "$($ids.Count - $failed) of $($ids.Count) done." -ForegroundColor $(if ($failed) { 'Yellow' } else { 'Green' })
    exit $(if ($failed) { 1 } else { 0 })
}
if ($ids.Count -eq 1) { $Id = $ids[0] }

# ---------------------------------------------------------------- pick a file
if ($Id) {
    # the app passes only the hex id shown in its list - never a filename (no quoting/injection)
    $m = @(Get-ChildItem -LiteralPath $QuarDir -Filter '*.quarantined' -File -Force -ErrorAction SilentlyContinue | Where-Object { (Get-QuarId $_.Name) -eq $Id })
    if ($m.Count -ne 1) { Write-Host "Expected one quarantined file for id $Id, found $($m.Count)" -ForegroundColor Red; exit 1 }
    $File = $m[0].FullName
}
if (-not $File) {
    $items = @(Get-ChildItem -LiteralPath $QuarDir -Filter '*.quarantined' -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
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
# only real quarantined binaries from this install's Quarantine\ (not a sidecar .json picked by tab-completion)
$File = (Resolve-Path -LiteralPath $File).ProviderPath
if ((Split-Path $File -Parent) -ne $QuarDir -or $File -notlike '*.quarantined') {
    Write-Host "Not a quarantined file from $QuarDir : $File" -ForegroundColor Red; exit 1
}

# ---------------------------------------------------------------- permanent delete (-Delete)
if ($Delete) {
    $dm = $null
    try { $dm = Get-Content -LiteralPath "$File.json" -Raw | ConvertFrom-Json } catch { }
    $was = if ($dm -and $dm.originalPath) { [string]$dm.originalPath } else { Split-Path $File -Leaf }
    if (-not $Yes -and (Read-Host "PERMANENTLY delete $was ? [y/N]") -notmatch '^[yY]$') { Write-Host 'Cancelled - nothing changed.'; exit 0 }
    Remove-Item -LiteralPath $File -Force
    Remove-Item -LiteralPath "$File.json" -Force -ErrorAction SilentlyContinue
    Remove-FromStatus (Split-Path $File -Leaf)
    # the malware verdict stays cached, so a fresh copy of the same file is still quarantined
    Add-Activity ([ordered]@{ msg = "DELETED from quarantine by user: $was"; verdict = 'deleted'; path = $was
                              sha256 = $(if ($dm) { [string]$dm.sha256 } else { '' }); reason = $(if ($dm) { "was quarantined for: $($dm.reason)" } else { '' }) })
    Write-Host "Permanently deleted: $was" -ForegroundColor Green
    exit 0
}

# ---------------------------------------------------------------- read metadata
$sidecar = "$File.json"
$meta = $null
if (Test-Path -LiteralPath $sidecar) { $meta = Get-Content -LiteralPath $sidecar -Raw | ConvertFrom-Json }
$origPath = if ($meta) { [string]$meta.originalPath } else { '' }
# leaf only - the original FOLDER is never used for writing; Split-Path -Leaf cannot yield '..' or '\'
$leaf = if ($origPath) { Split-Path $origPath -Leaf } else { (Split-Path $File -Leaf) -replace '\.quarantined$', '' }
# keep Restored\<name> under MAX_PATH (260) for PS 5.1: long names are cut, extension kept
if ($leaf.Length -gt 100) {
    $ext = [IO.Path]::GetExtension($leaf)
    if ($ext.Length -gt 20) { $ext = $ext.Substring(0, 20) }   # a 105-char "extension" would make the cut negative
    $leaf = $leaf.Substring(0, 100 - $ext.Length) + $ext
}

Write-Host ''
Write-Host "File:        $File"
if ($meta) {
    Write-Host "Came from:   $origPath"
    Write-Host "Quarantined: $($meta.quarantinedTime)  because: $($meta.reason)"
    Write-Host "SHA-256:     $($meta.sha256)"
} else { Write-Host 'No sidecar metadata - original location unknown.' -ForegroundColor Yellow }
Write-Host ''
# the bytes being released must be the ones that were judged (sidecar hash)
$qsha = [string](Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLower()
if (-not $meta -or -not $meta.sha256) {
    Write-Host 'No record (.json sidecar) for this file - cannot confirm what it is, not releasing.' -ForegroundColor Red; exit 1
}
if ($qsha -ne ([string]$meta.sha256).ToLower()) {
    Write-Host "Quarantined file does not match its recorded hash ($qsha vs $($meta.sha256)) - not releasing." -ForegroundColor Red; exit 1
}
$ans = if ($Yes) { 'y' } else { Read-Host "Release this file to $RestoreDir ? [y/N]" }
if ($ans -ne 'y' -and $ans -ne 'Y') { Write-Host 'Cancelled - nothing changed.'; exit 0 }

# ---------------------------------------------------------------- release (admin-only tree only)
# Restored\ inherits the install dir's ACL: Admins+SYSTEM full, Users read+execute.
if (-not (Test-Path -LiteralPath $RestoreDir)) { New-Item -ItemType Directory -Path $RestoreDir | Out-Null }

$dest = Join-Path $RestoreDir $leaf
if (Test-Path -LiteralPath $dest) {
    $dest = Join-Path $RestoreDir ((Get-Date -Format 'yyyyMMddHHmmss') + '_' + $leaf)   # never overwrite
}
Move-Item -LiteralPath $File -Destination $dest
# drop the quarantine lock: re-inherit Restored\'s ACL (Admins+SYSTEM full, you read+execute)
& "$env:SystemRoot\System32\icacls.exe" $dest /reset | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "WARN: could not reset permissions on the released file (exit $LASTEXITCODE)." -ForegroundColor Yellow }
Remove-Item -LiteralPath $sidecar -Force -ErrorAction SilentlyContinue
Remove-FromStatus (Split-Path $File -Leaf)

# allowlist the hash: the copy you make next must not be re-quarantined as "known malware"
$sha = [string](Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLower()
$allowPath = Join-Path $Root 'allowlist.json'
$allow = [ordered]@{}
if (Test-Path -LiteralPath $allowPath) {
    try { (Get-Content -LiteralPath $allowPath -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $allow[$_.Name] = $_.Value } } catch { }
}
$allow[$sha] = @{ name = $leaf; restoredTime = (Get-Date).ToUniversalTime().ToString('o') }
$allow | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $allowPath -Encoding UTF8

# record it in the activity log
$shown = if ($origPath) { $origPath } else { $dest }
Add-Activity ([ordered]@{ msg = "RESTORED by user: $shown"; verdict = 'restored'; path = $shown; sha256 = $sha; restoredTo = $dest
                          reason = $(if ($meta) { "was quarantined for: $($meta.reason)" } else { '' }) })

Write-Host ''
Write-Host "Released to: $dest" -ForegroundColor Green
Write-Host 'Next, from a NORMAL (not admin) window or File Explorer, copy it where you want it:'
Write-Host "  explorer `"$RestoreDir`"" -ForegroundColor Cyan
if ($origPath) { Write-Host "  (it came from: $(Split-Path $origPath -Parent))" }
Write-Host 'Its hash is allowlisted, so FileGate will not quarantine your copy again.'
Write-Host 'Reminder: this file was flagged as suspicious. Only keep it if you trust it.'
exit 0
