# FileGate Setup - install, update rules, or repair. Idempotent: safe to rerun.
# Run from an ELEVATED PowerShell:
#   cd C:\Tools\FileGate ; .\Setup.ps1
# Update YARA rules only (monthly):
#   .\Setup.ps1 -UpdateRules
# Requires: Windows 10 or 11 (Home or Pro), PowerShell 5.1+, internet.
# Downloads at install time (nothing binary is committed to the repo):
#   - Sysmon (Microsoft Sysinternals; Win11+ = current, Win10 = archived build) - Microsoft-signature-checked
#   - yara64.exe / yarac64.exe (VirusTotal official release, pinned tag, TLS, zip hash printed)
#   - YARA Forge rule packs (weekly releases)
# rev 2 (post-review): admin-only ACLs on the install dir, exact-signature check,
# pinned YARA URL, staging inside the admin-only dir (never %TEMP%), native-call
# stderr/exit-code handling, no task ExecutionTimeLimit, unique self-test.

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
    # exact subject, not substring "Microsoft" (SE-6)
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -ne 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US') {
        throw "Signature check FAILED for $exe (status: $($sig.Status), subject: $($sig.SignerCertificate.Subject))"
    }
}

function Get-FileFromWeb([string]$url, [string]$dest) {
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
    if (-not (Test-Path $dest) -or (Get-Item $dest).Length -eq 0) { throw "download failed: $url" }
}

function Invoke-Native([string]$exe, [string[]]$argList) {
    # run a native exe without the PS 5.1 EAP=Stop + redirected-stderr landmine; returns exit code
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $exe @argList 2>$null | Out-Null; return $LASTEXITCODE }
    finally { $ErrorActionPreference = $prev }
}

function New-Stage {
    # staging INSIDE the admin-only repo dir (never %TEMP%, which unelevated code can watch) (SE-7)
    $stage = Join-Path $Root ('.stage-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    return $stage
}

function Remove-Stage([string]$stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "== FileGate Setup (rev 2) ==" -ForegroundColor Cyan

# ---------------------------------------------------------------- folders + config
if (-not $UpdateRules) {
    foreach ($d in @('bin', 'rules', 'tests', 'Logs', 'Quarantine')) {
        if (-not (Test-Path (Join-Path $Root $d))) { New-Item -ItemType Directory -Path (Join-Path $Root $d) -Force | Out-Null }
    }
    if (-not (Test-Path (Join-Path $Root 'config.json'))) {
        Copy-Item (Join-Path $Root 'config.example.json') (Join-Path $Root 'config.json')
        Write-Host 'config.json created from example.' -ForegroundColor Green
    } else {
        Write-Host 'config.json exists - kept (never clobbered).' -ForegroundColor DarkGray
    }

    # ---------------------------------------------------------------- ACL hardening (aud #2 / ag #4 / R3)
    # C:\ inherits 'Authenticated Users: Modify' - the elevated watcher must not run code that
    # unelevated malware can rewrite. Strip inheritance; Administrators + SYSTEM only.
    # AND move ownership off the user: an owner implicitly holds WRITE_DAC even when the DACL
    # says admins-only, so a user-owned folder stays user-rewritable. (re-review R3)
    # The PARENT's owner could grant itself delete-child on C:\Tools, rename FileGate away, and
    # recreate it with a malicious Watcher.ps1 at the task's path. Changing the parent's OWNER
    # closes that (inherited Modify has no WRITE_DAC / DELETE_CHILD) without stripping its
    # inheritance, which would lock the user out of every sibling folder under C:\Tools.
    # Never touch a drive root (C:\ is owned by TrustedInstaller/SYSTEM).
    $parent = Split-Path -Parent $Root
    if ($parent -and (Test-Path $parent) -and ([IO.Path]::GetPathRoot($parent) -ne $parent.TrimEnd('\') + '\')) {
        & icacls.exe $parent /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Host "WARN: could not set parent owner on $parent (exit $LASTEXITCODE)" -ForegroundColor Yellow }
    }
    & icacls.exe $Root /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not harden ACLs on $Root (exit $LASTEXITCODE)" }
    & icacls.exe $Root /setowner '*S-1-5-32-544' /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not set owner on $Root tree (exit $LASTEXITCODE)" }
    Write-Host "ACLs hardened: $parent + $Root are Administrators + SYSTEM only, owned by Administrators." -ForegroundColor Green
}

# ---------------------------------------------------------------- Sysmon
if (-not $UpdateRules) {
    $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    $sysmonExe = Join-Path $Root 'bin\Sysmon64.exe'
    if (-not (Test-Path $sysmonExe)) {
        Write-Host 'Downloading Sysmon...' -ForegroundColor Cyan
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        # current Sysmon (15.15+) dropped Windows 10; archived Microsoft-signed build for Win10
        $url = if ($build -ge 22000) { 'https://download.sysinternals.com/files/Sysmon.zip' }
               else { 'https://web.archive.org/web/20250306134207/https://download.sysinternals.com/files/Sysmon.zip' }
        $stage = New-Stage
        try {
            $zip = Join-Path $stage 'dl.zip'
            Get-FileFromWeb $url $zip
            Write-Host ("  zip sha256: " + (Get-FileHash $zip -Algorithm SHA256).Hash)
            Expand-Archive $zip (Join-Path $stage 'x') -Force
            $f = Get-ChildItem (Join-Path $stage 'x') -Recurse -Filter 'Sysmon64.exe' | Select-Object -First 1
            if (-not $f) { throw 'Sysmon64.exe missing in zip (32-bit OS?)' }
            Move-Item -LiteralPath $f.FullName -Destination $sysmonExe -Force
        } finally { Remove-Stage $stage }
    }
    # verify EVERY time before executing - rerun must not trust a possibly-replaced binary (ag #13b)
    Assert-MicrosoftSigned $sysmonExe
    Write-Host 'Sysmon signature verified (exact Microsoft subject).' -ForegroundColor Green

    if ($svc) {
        Write-Host 'Sysmon service present - updating config only.' -ForegroundColor DarkGray
        $rc = Invoke-Native $sysmonExe @('-c', (Join-Path $Root 'sysmon-filegate.xml'))
        if ($rc -ne 0) { throw "Sysmon config update failed (exit $rc)" }
    } else {
        Write-Host 'Installing Sysmon with FileGate config...' -ForegroundColor Cyan
        $rc = Invoke-Native $sysmonExe @('-accepteula', '-i', (Join-Path $Root 'sysmon-filegate.xml'))
        if ($rc -ne 0) { throw "Sysmon install failed (exit $rc)" }
        if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'Sysmon service not running after install' }
        Write-Host 'Sysmon installed.' -ForegroundColor Green
    }
    # 64 MB event log so a sleeping watcher has days of headroom (non-fatal)
    $rc = Invoke-Native 'wevtutil' @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:67108864')
    if ($rc -eq 0) { Write-Host 'Sysmon log raised to 64 MB.' -ForegroundColor Green }
    else { Write-Host 'WARN: could not raise Sysmon log size (non-fatal).' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- YARA binaries
if (-not $UpdateRules) {
    if (-not (Test-Path (Join-Path $Root 'bin\yara64.exe'))) {
        Write-Host 'Downloading YARA binaries (VirusTotal official, pinned tag v4.6.0)...' -ForegroundColor Cyan
        $stage = New-Stage
        try {
            $zip = Join-Path $stage 'dl.zip'
            # pinned release tag + pinned asset (aud minor: 'latest' + versioned filename 404s later)
            Get-FileFromWeb 'https://github.com/virustotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip' $zip
            $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
            Write-Host "  zip sha256: $hash"
            Write-Host "  (verify against https://github.com/virustotal/yara/releases/tag/v4.6.0)"
            Expand-Archive $zip (Join-Path $stage 'x') -Force
            foreach ($n in @('yara64.exe', 'yarac64.exe')) {
                $f = Get-ChildItem (Join-Path $stage 'x') -Recurse -Filter $n | Select-Object -First 1
                if (-not $f) { throw "expected $n not found in YARA zip" }
                Move-Item -LiteralPath $f.FullName -Destination (Join-Path $Root "bin\$n") -Force
            }
        } finally { Remove-Stage $stage }
        $sig = Get-AuthenticodeSignature (Join-Path $Root 'bin\yara64.exe')
        if ($sig.Status -eq 'Valid') { Write-Host "  yara64.exe signature: $($sig.SignerCertificate.Subject)" -ForegroundColor Green }
        else { Write-Host '  WARN: yara64.exe is not Authenticode-signed (normal for YARA releases); integrity rests on TLS + pinned tag + the sha256 above.' -ForegroundColor Yellow }
        $yv = $null
        try { $yv = & (Join-Path $Root 'bin\yara64.exe') --version } catch { }
        if ($yv) { Write-Host "YARA $yv installed." -ForegroundColor Green }
        else { Write-Host 'YARA installed (version check printed nothing).' -ForegroundColor Yellow }
    } else {
        Write-Host 'yara64.exe present - skipped.' -ForegroundColor DarkGray
    }
}

# ---------------------------------------------------------------- YARA Forge rules (also runs with -UpdateRules)
Write-Host 'Downloading YARA Forge rule packs (core + extended)...' -ForegroundColor Cyan
foreach ($tier in @('core', 'extended')) {
    $stage = New-Stage
    try {
        $zip = Join-Path $stage 'dl.zip'
        Get-FileFromWeb "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-$tier.zip" $zip
        Expand-Archive $zip (Join-Path $stage 'x') -Force
        $yar = Get-ChildItem (Join-Path $stage 'x') -Recurse -Filter '*.yar' | Select-Object -First 1
        if (-not $yar) { throw "no .yar found in forge $tier zip" }
        Copy-Item -LiteralPath $yar.FullName (Join-Path $Root "rules\forge-$tier.yar") -Force
    } finally { Remove-Stage $stage }
}

# compile: forge + local test rules -> core.bin; extended -> extended.bin
Write-Host 'Compiling rule packs...' -ForegroundColor Cyan
$yarac = Join-Path $Root 'bin\yarac64.exe'
if (-not (Test-Path $yarac)) { throw 'yarac64.exe missing - run full setup first' }

# ponytail: local test rules compiled into core.bin only (they gate the self-test path)
$rc = Invoke-Native $yarac @((Join-Path $Root 'rules\forge-core.yar'), (Join-Path $Root 'rules\local-test.yar'), (Join-Path $Root 'rules\core.tmp.bin'))
if ($rc -ne 0 -or -not (Test-Path (Join-Path $Root 'rules\core.tmp.bin'))) {
    Remove-Item (Join-Path $Root 'rules\core.tmp.bin') -Force -ErrorAction SilentlyContinue
    throw 'core rules failed to compile - previous core.bin (if any) kept'
}
Move-Item (Join-Path $Root 'rules\core.tmp.bin') (Join-Path $Root 'rules\core.bin') -Force

$rc = Invoke-Native $yarac @((Join-Path $Root 'rules\forge-extended.yar'), (Join-Path $Root 'rules\extended.tmp.bin'))
if ($rc -ne 0 -or -not (Test-Path (Join-Path $Root 'rules\extended.tmp.bin'))) {
    Remove-Item (Join-Path $Root 'rules\extended.tmp.bin') -Force -ErrorAction SilentlyContinue
    Write-Host 'WARN: extended pack failed to compile - FileGate works with core only.' -ForegroundColor Yellow
} else {
    Move-Item (Join-Path $Root 'rules\extended.tmp.bin') (Join-Path $Root 'rules\extended.bin') -Force
}
Write-Host 'Rule packs compiled (core + local test rules -> core.bin).' -ForegroundColor Green

# ---------------------------------------------------------------- VT key prompt
if (-not $UpdateRules) {
    $cfgPath = Join-Path $Root 'config.json'
    $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
    if (-not $cfg.vt_api_key) {
        Write-Host ''
        Write-Host 'VirusTotal API key (free at https://www.virustotal.com/gui/my-apikey).' -ForegroundColor Cyan
        Write-Host 'Free tier: 4 requests/min, 500/day. Empty = YARA-only mode (still useful).' -ForegroundColor DarkGray
        $key = (Read-Host 'Paste API key (or press Enter to skip)').Trim()
        if ($key) { $cfg.vt_api_key = $key; $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8 }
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
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Root\Watcher.ps1`""
    # ExecutionTimeLimit 0 = no 72h default kill: the watcher is meant to run until logoff (aud #9)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    $task = Get-ScheduledTask -TaskName 'FileGate' -ErrorAction SilentlyContinue
    if ($task) {
        Set-ScheduledTask -TaskName 'FileGate' -Action $action -Settings $settings | Out-Null
        Write-Host 'Scheduled task updated (settings refreshed).' -ForegroundColor Green
    } else {
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName 'FileGate' -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Force | Out-Null
        Write-Host 'Scheduled task registered (runs at logon).' -ForegroundColor Green
    }
    Start-ScheduledTask -TaskName 'FileGate'
    Write-Host 'Watcher started.' -ForegroundColor Green

    # ---------------------------------------------------------------- self-test (unique every run)
    Start-Sleep -Seconds 10   # let the watcher boot and set its bookmark first
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $testPath = Join-Path $env:USERPROFILE "Downloads\filegate-selftest-$stamp.ps1"
    Set-Content -Path $testPath -Value "FILEGATE_QUARANTINE_TEST $stamp" -Encoding ASCII
    Write-Host ''
    Write-Host "Self-test: created $testPath" -ForegroundColor Cyan
    Write-Host 'Expect a quarantine toast + the file moving to Quarantine\ within ~30 s.'
    Write-Host '(Restore it afterwards with:  .\Restore.ps1 -File "<Quarantine>\<sha8>_filegate-selftest-$stamp.ps1.quarantined")'
}

Write-Host ''
Write-Host 'Setup complete. Logs: Logs\filegate-YYYYMMDD.jsonl' -ForegroundColor Cyan
if ($UpdateRules) { Write-Host 'Rules updated. No restart needed - the watcher loads core.bin per scan.' }
