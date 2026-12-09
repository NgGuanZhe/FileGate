# FileGate Setup - install, update rules, or repair. Idempotent: safe to rerun.
# Run from an ELEVATED PowerShell, in the cloned repo:
#   double-click Install.cmd in the clone - any folder works   (or:  cd <clone> ; .\src\Setup.ps1)
# Update YARA rules only (monthly):
#   & "$env:ProgramFiles\FileGate\Setup.ps1" -UpdateRules   (the installed copy, not the clone)
# Requires: Windows 10 or 11 (Home or Pro), PowerShell 5.1+, internet.
#
# The repo is SOURCE only. Setup INSTALLS to C:\Program Files\FileGate, which Windows already
# protects (users read-only, no rename/delete of the folder or its parent). The elevated
# watcher must never run from a location unelevated code can rename or rewrite - a user
# folder like C:\Tools can be renamed away and recreated.
# Downloads at install time (nothing binary is committed to the repo):
#   - Sysmon (Microsoft Sysinternals; Win11+ = current, Win10 = archived build) - Microsoft-signature-checked
#   - yara64.exe / yarac64.exe (VirusTotal official release, pinned tag, TLS, zip hash printed)
#   - YARA Forge core rule pack (weekly releases)

#Requires -Version 5.1
param([switch]$UpdateRules)
# Elevated: never auto-load modules from user-writable dirs. PS puts Documents\WindowsPowerShell\Modules
# FIRST in PSModulePath, so a planted module named like ConfigDefender would run as admin.
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12   # stock Win10 PS 5.1 defaults below GitHub's minimum
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path   # repo\src, or the install dir itself
$Root = Join-Path $env:ProgramFiles 'FileGate'

# --- must be elevated
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this from an ELEVATED PowerShell (right-click -> Run as administrator).' -ForegroundColor Red; exit 1 }

function Assert-MicrosoftSigned([string]$exe) {
    $sig = Get-AuthenticodeSignature $exe
    # exact subjects, not substring "Microsoft". Microsoft signs Sysinternals tools as "Microsoft
    # Corporation"; newer Sysmon releases come as "Microsoft Windows Publisher" (Windows signing).
    $okSubjects = @('CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US',
                    'CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US')
    $root = $null
    if ($sig.Status -eq 'Valid') {
        # and the chain must end at Microsoft's own root CA (Status Valid already proved the chain)
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$chain.Build($sig.SignerCertificate)
        $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Subject
    }
    if ($sig.Status -ne 'Valid' -or $okSubjects -notcontains $sig.SignerCertificate.Subject -or
        $root -notmatch '^CN=Microsoft Root Certificate Authority 20(10|11), O=Microsoft Corporation,') {
        throw "Signature check FAILED for $exe (status: $($sig.Status), subject: $($sig.SignerCertificate.Subject), root: $root)"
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
    # staging in the admin-only .private\ dir (never %TEMP%, which unelevated code can watch/write)
    $stage = Join-Path $Root ('.private\stage-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    return $stage
}

function Remove-Stage([string]$stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "== FileGate Setup (rev 3) - installing to $Root ==" -ForegroundColor Cyan

# ---------------------------------------------------------------- install files + folders + config
if (-not $UpdateRules) {
    foreach ($d in @('', 'bin', 'rules', 'Logs', 'Quarantine', 'Restored', '.private', 'selftest')) {
        $p = Join-Path $Root $d
        if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    # copy the program files from the repo (refreshed on every Setup run)
    if ($Here -ne $Root) {
        # repo layout (src\, config\, rules\) -> flat install layout. Setup.ps1 too: the monthly elevated
        # -UpdateRules then runs from the protected copy, not the user-writable clone.
        $Repo = Split-Path -Parent $Here
        $map = [ordered]@{
            'src\Setup.ps1' = 'Setup.ps1'; 'src\Watcher.ps1' = 'Watcher.ps1'; 'src\Restore.ps1' = 'Restore.ps1'
            'src\FileGate-UI.ps1' = 'FileGate-UI.ps1'; 'src\Uninstall.ps1' = 'Uninstall.ps1'; 'src\Toggle.ps1' = 'Toggle.ps1'
            'config\sysmon-filegate.xml' = 'sysmon-filegate.xml'; 'config\config.example.json' = 'config.example.json'
            'rules\local-test.yar' = 'rules\local-test.yar'
        }
        foreach ($f in $map.Keys) {
            Copy-Item -LiteralPath (Join-Path $Repo $f) -Destination (Join-Path $Root $map[$f]) -Force
        }
        Write-Host "Program files copied to $Root." -ForegroundColor Green
    }
    if (-not (Test-Path (Join-Path $Root 'config.json'))) {
        Copy-Item (Join-Path $Root 'config.example.json') (Join-Path $Root 'config.json')
        Write-Host 'config.json created from example.' -ForegroundColor Green
    } else {
        Write-Host 'config.json exists - kept (never clobbered).' -ForegroundColor DarkGray
    }

    # ---------------------------------------------------------------- ACLs
    # Install dir: Administrators + SYSTEM full, Users read+execute (Explorer can open Restored\ and
    # Logs\), owned by Administrators. Secrets and malware get no user access at all:
    #   config.json (VT API key), Quarantine\ (the files FileGate judged malicious),
    #   .private\ (download staging, VT upload copies and the API-key header file).
    & "$env:SystemRoot\System32\icacls.exe" $Root /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not set ACLs on $Root (exit $LASTEXITCODE)" }
    & "$env:SystemRoot\System32\icacls.exe" $Root /setowner '*S-1-5-32-544' /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not set owner on $Root tree (exit $LASTEXITCODE)" }
    foreach ($p in @((Join-Path $Root 'config.json'), (Join-Path $Root 'Quarantine'), (Join-Path $Root '.private'))) {
        $inh = if (Test-Path $p -PathType Container) { '(OI)(CI)' } else { '' }
        & "$env:SystemRoot\System32\icacls.exe" $p /inheritance:r /grant "*S-1-5-32-544:${inh}F" /grant "*S-1-5-18:${inh}F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not lock $p (exit $LASTEXITCODE)" }
    }
    Write-Host 'ACLs set: users read-only; config.json, Quarantine, .private admin-only; owner Administrators.' -ForegroundColor Green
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
    # verify EVERY time before executing - a rerun must not trust a possibly-replaced binary
    Assert-MicrosoftSigned $sysmonExe
    Write-Host 'Sysmon signature verified (exact Microsoft subject).' -ForegroundColor Green

    # remember whether FileGate installed Sysmon, so Uninstall only removes what we added
    $sysmonOwned = Join-Path $Root '.sysmon-installed-by-filegate'
    $sysmonExternal = Join-Path $Root '.sysmon-config-external'
    if ($svc -and (Test-Path -LiteralPath $sysmonExternal)) {
        Write-Host 'Sysmon config is managed by you (merged FileGate rules) - left as is; the self-test below checks it.' -ForegroundColor DarkGray
    } elseif ($svc -and -not (Test-Path -LiteralPath $sysmonOwned)) {
        Write-Host ''
        Write-Host 'Sysmon is ALREADY installed on this PC (another tool may rely on it).' -ForegroundColor Yellow
        Write-Host "FileGate's config replaces the current one and turns off Sysmon's other logging (processes, network...)." -ForegroundColor Yellow
        Write-Host '  R = replace it with FileGate''s config'
        Write-Host '  K = keep mine - I have merged config\sysmon-filegate.xml into it (FileGate never touches it again)'
        $ans = Read-Host 'R / K / Enter = stop'
        if ($ans -match '^[kK]$') {
            Set-Content -LiteralPath $sysmonExternal -Value (Get-Date -Format o)
            Write-Host 'Keeping your Sysmon config. The self-test below confirms FileGate gets the events it needs.' -ForegroundColor Green
        } elseif ($ans -notmatch '^[rR]$') {
            throw 'Stopped: existing Sysmon left untouched. Merge config\sysmon-filegate.xml into your Sysmon config, then re-run Setup and pick K.'
        } else {
        $rc = Invoke-Native $sysmonExe @('-c', (Join-Path $Root 'sysmon-filegate.xml'))
        if ($rc -ne 0) { throw "Sysmon config update failed (exit $rc)" }
        Write-Host 'Existing Sysmon now uses the FileGate config (Uninstall will leave Sysmon installed).' -ForegroundColor Green
        }
    } elseif ($svc) {
        Write-Host 'Sysmon service present - updating config only.' -ForegroundColor DarkGray
        $rc = Invoke-Native $sysmonExe @('-c', (Join-Path $Root 'sysmon-filegate.xml'))
        if ($rc -ne 0) { throw "Sysmon config update failed (exit $rc)" }
    } else {
        Write-Host 'Installing Sysmon with FileGate config...' -ForegroundColor Cyan
        $rc = Invoke-Native $sysmonExe @('-accepteula', '-i', (Join-Path $Root 'sysmon-filegate.xml'))
        if ($rc -ne 0) { throw "Sysmon install failed (exit $rc)" }
        if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'Sysmon service not running after install' }
        Set-Content -LiteralPath $sysmonOwned -Value (Get-Date -Format o)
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
            # pinned release tag + pinned asset ('latest' + a versioned filename would 404 later)
            Get-FileFromWeb 'https://github.com/virustotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip' $zip
            # pinned: SHA-256 GitHub publishes for this release asset (api.github.com .../releases/tags/v4.6.0)
            $hash = (Get-FileHash $zip -Algorithm SHA256).Hash
            if ($hash -ne '5E7124F173ED442458429AC0F79A4DB2C024CC183C595737D477A7575D81E6DC') { throw "YARA zip hash mismatch ($hash) - refusing to install" }
            Write-Host '  zip sha256 matches the pinned release hash.' -ForegroundColor Green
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
# core pack only: the watcher scans with core.bin (extended was compiled but never used)
Write-Host 'Downloading YARA Forge core rule pack...' -ForegroundColor Cyan
$stage = New-Stage
try {
    $zip = Join-Path $stage 'dl.zip'
    Get-FileFromWeb 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip' $zip
    Expand-Archive $zip (Join-Path $stage 'x') -Force
    # the exact asset, not "first .yar found"
    $yar = @(Get-ChildItem (Join-Path $stage 'x') -Recurse -Filter 'yara-rules-core.yar')
    if ($yar.Count -ne 1) { throw "expected exactly one yara-rules-core.yar in the forge core zip, found $($yar.Count)" }
    $yar = $yar[0]
    Copy-Item -LiteralPath $yar.FullName (Join-Path $Root 'rules\forge-core.yar') -Force
} finally { Remove-Stage $stage }

Write-Host 'Compiling rules...' -ForegroundColor Cyan
$yarac = Join-Path $Root 'bin\yarac64.exe'
if (-not (Test-Path $yarac)) { throw 'yarac64.exe missing - run full setup first' }
# local test rules are compiled into core.bin (they gate the self-test path)
$rc = Invoke-Native $yarac @((Join-Path $Root 'rules\forge-core.yar'), (Join-Path $Root 'rules\local-test.yar'), (Join-Path $Root 'rules\core.tmp.bin'))
if ($rc -ne 0 -or -not (Test-Path (Join-Path $Root 'rules\core.tmp.bin'))) {
    Remove-Item (Join-Path $Root 'rules\core.tmp.bin') -Force -ErrorAction SilentlyContinue
    throw 'core rules failed to compile - previous core.bin (if any) kept'
}
Move-Item (Join-Path $Root 'rules\core.tmp.bin') (Join-Path $Root 'rules\core.bin') -Force
Remove-Item (Join-Path $Root 'rules\extended.bin'), (Join-Path $Root 'rules\forge-extended.yar') -Force -ErrorAction SilentlyContinue
Write-Host 'Rules compiled (YARA Forge core + local test rules -> core.bin).' -ForegroundColor Green

# ---------------------------------------------------------------- VT key prompt
if (-not $UpdateRules) {
    $cfgPath = Join-Path $Root 'config.json'
    $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
    if (-not $cfg.vt_api_key) {
        Write-Host ''
        Write-Host 'VirusTotal API key (free at https://www.virustotal.com/gui/my-apikey).' -ForegroundColor Cyan
        Write-Host 'Free tier: 4 requests/min, 500/day. Empty = YARA-only mode (still useful).' -ForegroundColor DarkGray
        $key = (Read-Host 'Paste API key (or press Enter to skip)').Trim()
        # same shape check the watcher applies - a bad key would make the watcher refuse to start
        while ($key -and $key -notmatch '^[A-Za-z0-9]{20,}[A-Za-z0-9_-]*$') {
            $key = (Read-Host 'That does not look like a VT API key (letters/digits, 64 chars). Paste again, or Enter to skip').Trim()
        }
        if ($key) {
            $cfg.vt_api_key = $key
            # hash lookups only send a fingerprint; uploading sends the whole file, which VirusTotal shares
            # with its partners and premium customers - an explicit choice, default No
            Write-Host ''
            Write-Host 'Unknown executables (never seen by VirusTotal) can also be UPLOADED for analysis.' -ForegroundColor Cyan
            Write-Host 'Uploaded files are shared by VirusTotal with security vendors and premium users. Scripts are never uploaded.' -ForegroundColor DarkGray
            $up = Read-Host 'Upload unknown executables to VirusTotal? [y/N]'
            $cfg | Add-Member -NotePropertyName upload_enabled -NotePropertyValue ($up -match '^[yY]$') -Force
            $cfg | Add-Member -NotePropertyName upload_consent -NotePropertyValue 1 -Force
            $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8
            Write-Host ("Uploads " + $(if ($cfg.upload_enabled) { 'ON' } else { 'OFF (hash lookups only)' }) + " - change upload_enabled in $cfgPath any time.") -ForegroundColor Green
        }
    } else {
        Write-Host 'VT key already configured.' -ForegroundColor DarkGray
        # installs from before uploads became opt-in had them ON by default: ask once
        if ($cfg.upload_enabled -eq $true -and -not $cfg.upload_consent) {
            Write-Host 'Uploads of unknown executables to VirusTotal are ON (old default). Uploaded files are shared with security vendors and premium users.' -ForegroundColor Yellow
            $up = Read-Host 'Keep uploading unknown executables? [y/N]'
            $cfg.upload_enabled = ($up -match '^[yY]$')
            $cfg | Add-Member -NotePropertyName upload_consent -NotePropertyValue 1 -Force
            $cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath -Encoding UTF8
            Write-Host ("Uploads " + $(if ($cfg.upload_enabled) { 'ON' } else { 'OFF (hash lookups only)' })) -ForegroundColor Green
        }
    }
}

# ---------------------------------------------------------------- Defender
if (-not $UpdateRules) {
    try {
        if (-not (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) {
            Write-Host 'WARN: Microsoft Defender real-time protection is OFF. FileGate is a second gate, not a replacement -' -ForegroundColor Yellow
            Write-Host '      turn it on in Windows Security (a leftover third-party antivirus may be keeping it passive).' -ForegroundColor Yellow
        } else { Write-Host 'Defender real-time protection is on.' -ForegroundColor Green }
    } catch { Write-Host 'WARN: could not read Defender status.' -ForegroundColor Yellow }

    $quar = Join-Path $Root 'Quarantine'
    try {
        $prefs = Get-MpPreference -ErrorAction SilentlyContinue
        if ($prefs -and $prefs.ExclusionPath -notcontains $quar) {
            Write-Host ''
            $ans = Read-Host "Exclude Quarantine folder from Defender? Keeps verdicts/restores possible (folder is admins-only) [Y/n]"
            if ($ans -ne 'n') {
                Add-MpPreference -ExclusionPath $quar
                Set-Content -LiteralPath (Join-Path $Root '.defender-exclusion-by-filegate') -Value (Get-Date -Format o)
                Write-Host 'Defender exclusion added.' -ForegroundColor Green
            } else { Write-Host 'Skipped - Defender may delete quarantined files.' -ForegroundColor Yellow }
        }
    } catch { Write-Host 'Defender preference API unavailable - skipped exclusion.' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- scheduled task
# UNELEVATED hidden PowerShell (tray, app) goes through "conhost.exe --headless": with Windows
# Terminal as the default terminal (Win11), -WindowStyle Hidden still opens a terminal window and
# closing it kills the process. The ELEVATED watcher runs powershell.exe directly: Windows Terminal
# never hosts elevated programs, and wrapping it would make Stop-ScheduledTask kill only conhost -
# leaving the watcher orphaned (still running, and its YARA child processes failing 0xC0000142).
$conhost = "$env:SystemRoot\System32\conhost.exe"
if (-not $UpdateRules) {
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Root\Watcher.ps1`""
    # ExecutionTimeLimit 0 = no 72h default kill: the watcher is meant to run until logoff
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
    # a running watcher holds watcher.lock and the task ignores a second start - stop it first so
    # updated scripts/config actually take effect
    if ((Get-ScheduledTask -TaskName 'FileGate').State -eq 'Running') {
        Stop-ScheduledTask -TaskName 'FileGate'
        Start-Sleep -Seconds 2
        Write-Host 'Stopped the running watcher to load the new version.' -ForegroundColor DarkGray
    }
    # plus any watcher left running outside the task (e.g. orphaned by the 3.5 conhost wrapper)
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*-File*`"$Root\Watcher.ps1`"*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
    Start-ScheduledTask -TaskName 'FileGate'
    Write-Host 'Watcher started.' -ForegroundColor Green

    # ---------------------------------------------------------------- app entry points
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $lnk = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FileGate.lnk"
    $sh = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    $sh.TargetPath = $conhost
    $sh.Arguments = "--headless `"$ps`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File `"$Root\FileGate-UI.ps1`""
    $sh.IconLocation = "$env:SystemRoot\System32\shell32.dll,47"
    $sh.Description = 'FileGate - status, activity and quarantine'
    $sh.WorkingDirectory = $env:SystemRoot   # an open window must not hold the install dir (uninstall)
    $sh.Save()
    # On-Off switch (asks for admin; turning off stays off across restarts until switched back on)
    $sh = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\FileGate On-Off.lnk")
    $sh.TargetPath = $ps
    $sh.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$Root\Toggle.ps1`""
    $sh.IconLocation = "$env:SystemRoot\System32\shell32.dll,27"
    $sh.Description = 'Turn FileGate off (stays off) or back on'
    $sh.WorkingDirectory = $env:SystemRoot
    $sh.Save()
    # tray icon: its own scheduled task - runs as you, UNELEVATED (Limited), at every sign-in.
    # Setup starts it now through the same task (launching it straight from this elevated window
    # would make it elevated; going via Explorer proved unreliable).
    Remove-Item -LiteralPath "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\FileGate Tray.lnk" -Force -ErrorAction SilentlyContinue   # older installs
    $trayAction = New-ScheduledTaskAction -Execute $conhost -WorkingDirectory $env:SystemRoot `
        -Argument "--headless `"$ps`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File `"$Root\FileGate-UI.ps1`" -Tray"
    $traySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName 'FileGate Tray' -Action $trayAction -Settings $traySettings -Force `
        -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME) `
        -Principal (New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited) | Out-Null
    # swap in the new version: close any running icon (else the new one sees it and exits)
    Stop-ScheduledTask -TaskName 'FileGate Tray' -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*-File*`"$Root\FileGate-UI.ps1`" -Tray*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1   # old icon fully gone (mutex released, task idle) - IgnoreNew would drop the start
    Start-ScheduledTask -TaskName 'FileGate Tray'
    Write-Host 'Status icon started (notification area - click ^ by the clock).' -ForegroundColor Green
    # Settings -> Apps entry with a normal Uninstall button
    $arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FileGate'
    New-Item -Path $arp -Force | Out-Null
    $vals = @{ DisplayName = 'FileGate'; DisplayVersion = $(if ((Get-Content -Raw (Join-Path $Root 'Watcher.ps1')) -match "FileGateVersion\s*=\s*'([0-9.]+)'") { $Matches[1] } else { '0' }); Publisher = 'FileGate (local)'; InstallLocation = $Root
               DisplayIcon = "$env:SystemRoot\System32\shell32.dll,47"
               UninstallString = "`"$ps`" -NoProfile -ExecutionPolicy Bypass -File `"$Root\Uninstall.ps1`"" }
    foreach ($k in $vals.Keys) { New-ItemProperty -Path $arp -Name $k -Value $vals[$k] -PropertyType String -Force | Out-Null }
    foreach ($k in 'NoModify', 'NoRepair') { New-ItemProperty -Path $arp -Name $k -Value 1 -PropertyType DWord -Force | Out-Null }
    Write-Host 'Start menu entry "FileGate" and Settings -> Apps entry created.' -ForegroundColor Green

    # ---------------------------------------------------------------- self-test (unique every run)
    Start-Sleep -Seconds 10   # let the watcher boot and set its bookmark first
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    # admin-WRITABLE folder inside the install dir (users can read; the watcher scans it): an
    # elevated write into a user folder like Downloads could be redirected by a planted link
    $testPath = Join-Path $Root "selftest\filegate-selftest-$stamp.ps1"
    # marker split in two so Setup.ps1 itself never matches the self-test YARA rule (the repo is scanned too)
    $fs = [IO.File]::Open($testPath, 'CreateNew', 'Write', 'None')
    try { $b = [Text.Encoding]::ASCII.GetBytes(('FILEGATE_QUARANTINE_' + 'TEST') + " $stamp"); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
    Write-Host ''
    Write-Host "Self-test: created $testPath - waiting for FileGate to quarantine it (90 s; longer while it catches up on older files)..." -ForegroundColor Cyan
    $passed = $false
    # after the watcher was off, it first works through the events it missed (oldest first): keep
    # waiting while its log is still growing, up to 10 min; give up after 90 s if it has gone quiet
    $logSize = { (Get-ChildItem -LiteralPath (Join-Path $Root 'Logs') -Filter 'filegate-*.jsonl' -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum }
    $lastSize = & $logSize; $quietSince = 0
    for ($i = 0; $i -lt 300 -and -not $passed -and ($i - $quietSince) -lt 45; $i++) {
        Start-Sleep -Seconds 2
        $size = & $logSize; if ($size -ne $lastSize) { $lastSize = $size; $quietSince = $i }
        if ($i % 5 -eq 4) {   # progress every 10 s, so a long catch-up doesn't look like a hang
            $quiet = ($i - $quietSince) * 2
            if ($quiet -lt 10) { Write-Host "  $(($i + 1) * 2) s: FileGate is still working through files (usually ones it missed while it was off) - please wait, up to 10 min" -ForegroundColor DarkGray }
            else { Write-Host "  $(($i + 1) * 2) s: no FileGate activity for $quiet s - giving up at 90 s of no activity" -ForegroundColor Yellow }
        }
        $qf = @(Get-ChildItem -LiteralPath (Join-Path $Root 'Quarantine') -Filter "*filegate-selftest-$stamp*.quarantined" -File -Force -ErrorAction SilentlyContinue)
        # complete containment: moved, recorded (sidecar) and admin-owned
        $passed = (-not (Test-Path -LiteralPath $testPath)) -and $qf.Count -eq 1 -and
                  (Test-Path -LiteralPath ($qf[0].FullName + '.json')) -and
                  ((Get-Acl -LiteralPath $qf[0].FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') -and
                  # locked = no access rule for anyone but Administrators / SYSTEM
                  @((Get-Acl -LiteralPath $qf[0].FullName).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
                    Where-Object { $_.IdentityReference.Value -notin 'S-1-5-32-544', 'S-1-5-18' }).Count -eq 0
    }
    if ($passed) {
        Write-Host 'SELF-TEST PASSED: Sysmon saw the file, YARA flagged it, and it was quarantined, locked and recorded.' -ForegroundColor Green
        # tidy up: this run's test file, plus any left by an earlier run that failed (quarantined after
        # Setup gave up). Only files whose record says they came from the admin-only selftest folder -
        # never something merely named like a test file. The app's list updates within 30 s.
        $selftestDir = (Join-Path $Root 'selftest').TrimEnd('\') + '\'
        $tests = @(Get-ChildItem -LiteralPath (Join-Path $Root 'Quarantine') -Filter '*.quarantined' -File -Force -ErrorAction SilentlyContinue | Where-Object {
            $m = $null; try { $m = Get-Content -LiteralPath ($_.FullName + '.json') -Raw | ConvertFrom-Json } catch { }
            $m -and ([string]$m.originalPath).StartsWith($selftestDir, [StringComparison]::OrdinalIgnoreCase)
        })
        foreach ($t in $tests) { Remove-Item -LiteralPath $t.FullName, ($t.FullName + '.json') -Force -ErrorAction SilentlyContinue }
        $left = @($tests | Where-Object { Test-Path -LiteralPath $_.FullName }).Count
        if ($left -gt 0) { Write-Host "(Could not remove $left test file(s) from quarantine - delete them in the FileGate app.)" -ForegroundColor Yellow }
        else { Write-Host "(Test file removed from quarantine$(if ($tests.Count -gt 1) { ", plus $($tests.Count - 1) left by an earlier run" }).)" -ForegroundColor DarkGray }
    } else {
        Write-Host "SELF-TEST FAILED: the test file was not quarantined within $([int]($i * 2)) s." -ForegroundColor Red
        Write-Host "Check $Root\Logs\filegate-$(Get-Date -Format yyyyMMdd).jsonl and the Sysmon service, then re-run Setup." -ForegroundColor Red
        Write-Host 'Setup did NOT verify protection.' -ForegroundColor Red
        exit 1
    }
}

Write-Host ''
Write-Host "Setup complete. Installed to $Root. Logs: $Root\Logs\filegate-YYYYMMDD.jsonl" -ForegroundColor Cyan
if ($UpdateRules) { Write-Host 'Rules updated. No restart needed - the watcher loads core.bin per scan.' }
else {
    Write-Host 'Open FileGate from the Start menu to see status, activity and quarantined files.' -ForegroundColor Cyan
    Write-Host "Monthly rule update (elevated):  & `"$Root\Setup.ps1`" -UpdateRules" -ForegroundColor Cyan
}
