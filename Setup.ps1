# FileGate Setup - install, update rules, or repair. Idempotent: safe to rerun.
# Run from an ELEVATED PowerShell:
#   cd C:\Tools\FileGate ; .\Setup.ps1
# Update YARA rules only (monthly):
#   .\Setup.ps1 -UpdateRules
# Requires: Windows 10 or 11 (Home or Pro), PowerShell 5.1+, internet.
# Downloads at install time (nothing binary is committed to the repo):
#   - Sysmon (Microsoft Sysinternals; Win11+ = current, Win10 = archived build)
#   - yara64.exe / yarac64.exe (VirusTotal official Windows binaries)
#   - YARA Forge rule packs (weekly releases)

#Requires -Version 5.1
param([switch]$UpdateRules)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

# --- must be elevated
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (right-click -> Run as administrator).' -ForegroundColor Red; exit 1 }

function Assert-MicrosoftSigned([string]$exe) {
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
        throw "Signature check FAILED for $exe (status: $($sig.Status)) - refusing to run."
    }
}

function Get-FileFromWeb([string]$url, [string]$dest) {
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    if (-not (Test-Path $dest) -or (Get-Item $dest).Length -eq 0) { throw "download failed: $url" }
}

function Expand-Zip([string]$zip, [string]$dest) {
    if (Get-Command Expand-Archive -ErrorAction SilentlyContinue) { Expand-Archive $zip $dest -Force }
    else {
        $sh = New-Object -ComObject Shell.Application
        $sh.NameSpace($dest).CopyHere($sh.NameSpace($zip).Items())
    }
}

Write-Host "== FileGate Setup ==" -ForegroundColor Cyan

# ---------------------------------------------------------------- folders + config
if (-not $UpdateRules) {
    foreach ($d in @('bin', 'rules', 'Logs', 'Quarantine', 'docs')) {
        if (-not (Test-Path (Join-Path $Root $d))) { New-Item -ItemType Directory -Path (Join-Path $Root $d) -Force | Out-Null }
    }
    if (-not (Test-Path (Join-Path $Root 'config.json'))) {
        Copy-Item (Join-Path $Root 'config.example.json') (Join-Path $Root 'config.json')
        Write-Host 'config.json created from example.' -ForegroundColor Green
    } else {
        Write-Host 'config.json exists - kept (never clobbered).' -ForegroundColor DarkGray
    }
}

# ---------------------------------------------------------------- Sysmon (skip with -UpdateRules)
if (-not $UpdateRules) {
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "Sysmon already installed ($($svc.Status)). Updating config only." -ForegroundColor DarkGray
        & (Join-Path $Root 'bin\Sysmon64.exe') -c (Join-Path $Root 'sysmon-filegate.xml') | Out-Null
    } else {
        Write-Host 'Downloading Sysmon...' -ForegroundColor Cyan
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        $tmp = Join-Path $env:TEMP 'FileGate-Sysmon.zip'
        if ($build -ge 22000) {
            Get-FileFromWeb 'https://download.sysinternals.com/files/Sysmon.zip' $tmp
        } else {
            # current Sysmon (15.15+) dropped Windows 10; archived Microsoft-signed build
            Get-FileFromWeb 'http://web.archive.org/web/20250306134207/https://download.sysinternals.com/files/Sysmon.zip' $tmp
        }
        Expand-Zip $tmp (Join-Path $Root 'bin')
        $sysmonExe = Join-Path $Root 'bin\Sysmon64.exe'
        if (-not (Test-Path $sysmonExe)) { throw 'Sysmon64.exe missing after extraction (32-bit OS?)' }
        Assert-MicrosoftSigned $sysmonExe
        Write-Host 'Installing Sysmon with FileGate config...' -ForegroundColor Cyan
        & $sysmonExe -accepteula -i (Join-Path $Root 'sysmon-filegate.xml') | Out-Null
        if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'Sysmon service not running after install' }
        Write-Host 'Sysmon installed.' -ForegroundColor Green
    }
    # 64 MB event log so a sleeping watcher has days of headroom (non-fatal if it fails)
    try { & wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:67108864
        Write-Host 'Sysmon log raised to 64 MB.' -ForegroundColor Green
    } catch { Write-Host 'WARN: could not raise Sysmon log size (non-fatal).' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- YARA binaries
if (-not $UpdateRules) {
    if (-not (Test-Path (Join-Path $Root 'bin\yara64.exe'))) {
        Write-Host 'Downloading YARA binaries (VirusTotal official)...' -ForegroundColor Cyan
        $tmp = Join-Path $env:TEMP 'FileGate-yara.zip'
        Get-FileFromWeb 'https://github.com/virustotal/yara/releases/latest/download/yara-4.6.0-2443-win64.zip' $tmp
        Expand-Zip $tmp (Join-Path $env:TEMP 'FileGate-yara-extract')
        Get-ChildItem (Join-Path $env:TEMP 'FileGate-yara-extract') -Recurse -Include 'yara64.exe', 'yarac64.exe' |
            Copy-Item -Destination (Join-Path $Root 'bin') -Force
        Remove-Item (Join-Path $env:TEMP 'FileGate-yara-extract') -Recurse -Force -ErrorAction SilentlyContinue
        $yv = & (Join-Path $Root 'bin\yara64.exe') --version
        Write-Host "YARA $yv installed." -ForegroundColor Green
    } else {
        Write-Host 'yara64.exe present - skipped.' -ForegroundColor DarkGray
    }
}

# ---------------------------------------------------------------- YARA Forge rules (also runs with -UpdateRules)
Write-Host 'Downloading YARA Forge rule packs (core + extended)...' -ForegroundColor Cyan
foreach ($tier in @('core', 'extended')) {
    $tmp = Join-Path $env:TEMP "FileGate-forge-$tier.zip"
    Get-FileFromWeb "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-$tier.zip" $tmp
    $ex = Join-Path $env:TEMP "FileGate-forge-$tier"
    if (Test-Path $ex) { Remove-Item $ex -Recurse -Force }
    Expand-Zip $tmp $ex
    $yar = Get-ChildItem $ex -Recurse -Filter "*.yar" | Select-Object -First 1
    if (-not $yar) { throw "no .yar found in forge $tier zip" }
    Copy-Item $yar.FullName (Join-Path $Root "rules\forge-$tier.yar") -Force
    Remove-Item $ex -Recurse -Force -ErrorAction SilentlyContinue
}

# compile: forge + local test rules -> core.bin; extended -> extended.bin
Write-Host 'Compiling rule packs...' -ForegroundColor Cyan
$yarac = Join-Path $Root 'bin\yarac64.exe'
$yaraExe = Join-Path $Root 'bin\yara64.exe'
if (-not (Test-Path $yarac)) { throw 'yarac64.exe missing - run full setup first' }

# ponytail: local test rules compiled into core.bin only (they gate the self-test path)
$null = & $yarac (Join-Path $Root 'rules\forge-core.yar') (Join-Path $Root 'rules\local-test.yar') (Join-Path $Root 'rules\core.tmp.bin') 2>&1
if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $Root 'rules\core.tmp.bin'))) {
    Remove-Item (Join-Path $Root 'rules\core.tmp.bin') -Force -ErrorAction SilentlyContinue
    throw 'core rules failed to compile - previous core.bin (if any) kept'
}
Move-Item (Join-Path $Root 'rules\core.tmp.bin') (Join-Path $Root 'rules\core.bin') -Force

$null = & $yarac (Join-Path $Root 'rules\forge-extended.yar') (Join-Path $Root 'rules\extended.tmp.bin') 2>&1
if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $Root 'rules\extended.tmp.bin'))) {
    Remove-Item (Join-Path $Root 'rules\extended.tmp.bin') -Force -ErrorAction SilentlyContinue
    Write-Host 'WARN: extended pack failed to compile - FileGate works with core only.' -ForegroundColor Yellow
} else {
    Move-Item (Join-Path $Root 'rules\extended.tmp.bin') (Join-Path $Root 'rules\extended.bin') -Force
}
$ruleCount = (& $yaraExe --list-rules (Join-Path $Root 'rules\core.bin') 2>$null | Measure-Object).Count
Write-Host "Rule packs compiled ($ruleCount core rules)." -ForegroundColor Green

# ---------------------------------------------------------------- VT key prompt
if (-not $UpdateRules) {
    $cfgPath = Join-Path $Root 'config.json'
    $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
    if (-not $cfg.vt_api_key) {
        Write-Host ''
        Write-Host 'VirusTotal API key (free at https://www.virustotal.com/gui/my-apikey).' -ForegroundColor Cyan
        Write-Host 'Free tier: 4 requests/min, 500/day. Empty = YARA-only mode (still useful).' -ForegroundColor DarkGray
        $key = Read-Host 'Paste API key (or press Enter to skip)'
        if ($key) { $cfg.vt_api_key = [string]$key; $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8 }
    } else { Write-Host 'VT key already configured.' -ForegroundColor DarkGray }
}

# ---------------------------------------------------------------- Defender quarantine exclusion
if (-not $UpdateRules) {
    $quar = Join-Path $Root 'Quarantine'
    try {
        $prefs = Get-MpPreference -ErrorAction SilentlyContinue
        if ($prefs -and $prefs.ExclusionPath -notcontains $quar) {
            Write-Host ''
            $ans = Read-Host "Exclude Quarantine folder from Defender? Keeps verdicts/restores possible (folder is admins-only) [Y/n]"
            if ($ans -ne 'n') {
                Add-MpPreference -ExclusionPath $quar
                Write-Host 'Defender exclusion added.' -ForegroundColor Green
            } else { Write-Host 'Skipped - Defender may delete quarantined files.' -ForegroundColor Yellow }
        }
    } catch { Write-Host 'Defender preference API unavailable - skipped exclusion.' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- scheduled task
if (-not $UpdateRules) {
    $task = Get-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Root\Watcher.ps1`""
    if ($task) {
        Set-ScheduledTask -TaskName 'FileGate' -Action $action | Out-Null
        Write-Host 'Scheduled task updated.' -ForegroundColor Green
    } else {
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName 'FileGate' -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Force | Out-Null
        Write-Host 'Scheduled task registered (runs at logon).' -ForegroundColor Green
    }
    Start-ScheduledTask -TaskName 'FileGate'
    Write-Host 'Watcher started.' -ForegroundColor Green
}

# ---------------------------------------------------------------- self-test
if (-not $UpdateRules) {
    Write-Host ''
    Write-Host 'Self-test: drop a harmless marker file and confirm the pipeline sees it...' -ForegroundColor Cyan
    $testPath = Join-Path $env:USERPROFILE 'Downloads\filegate-selftest.ps1'
    Set-Content -Path $testPath -Value 'FILEGATE_QUARANTINE_TEST' -Encoding ASCII
    Write-Host "Created $testPath - watch for the quarantine toast / Quarantine folder entry within ~30 s."
    Write-Host '(It contains the marker string that the self-test YARA rule matches.)'
}

Write-Host ''
Write-Host 'Setup complete. Logs: Logs\filegate-YYYYMMDD.jsonl' -ForegroundColor Cyan
if ($UpdateRules) { Write-Host 'Rules updated. No restart needed - the watcher loads core.bin per scan.' }
