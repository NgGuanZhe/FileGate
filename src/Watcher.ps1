# FileGate Watcher - resident gate for new risky files.
# Tails Sysmon events 11 (create), 15 (mark-of-the-web) and 29 (new PE by content),
# gates each file: YARA local -> VirusTotal cloud -> quarantine.
# Runs at logon via Task Scheduler (RunLevel Highest) from C:\Program Files\FileGate.
# VT optional (no key = YARA-only mode).
# Engine: Windows PowerShell 5.1 (WinRT toasts need 5.1; uploads use in-box curl.exe).
#
# rev 3: cached-malware re-quarantine + restore allowlist, writer-handle stability gate
# keyed by path (no fixed cutoff), Event 29 + incomplete-suffix rename tracking, high-signal
# VT ceiling + compound malware tokens, junction/hash checks around the quarantine move,
# VT scope policy, persistent VT-deferred queue, VT poll backoff, YARA timeout, Defender
# RTP check, short quarantine names, admin-only .private\ for the API key and upload copies.

#Requires -Version 5.1
# Elevated: never auto-load modules from user-writable dirs. PS puts Documents\WindowsPowerShell\Modules
# FIRST in PSModulePath, so a planted module named like ConfigDefender would run as admin.
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$ErrorActionPreference = 'Continue'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:Root      = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:LogDir    = Join-Path $Root 'Logs'
$script:QuarDir   = Join-Path $Root 'Quarantine'
$script:BinDir    = Join-Path $Root 'bin'
$script:RulesDir  = Join-Path $Root 'rules'
$script:StatePath = Join-Path $Root 'state.json'
$script:AllowPath = Join-Path $Root 'allowlist.json'
$script:EventLog  = 'Microsoft-Windows-Sysmon/Operational'
$script:SelfRoot  = $Root.ToLower() + '\'
$script:SelfTestDir = $script:SelfRoot + 'selftest\'   # Setup's test drop (admin-writable, users read): scanned like any file
$FileGateVersion  = '3.6'   # the one version string (Setup reads it from here for Settings -> Apps)
$script:lastVt     = [datetime]::MinValue
$script:Pending    = @{}   # lower-case path -> file waiting for stability
$script:VtPoll     = @()   # pending VT analysis polls
$script:VtQueue    = @()   # YARA done, waiting for a VT lookup slot (one per vt_min_interval_sec)
$script:Burst      = @{}   # creating program -> files needing VT in the current 10-min window
$script:RetryQueue = @()   # locked-file retries
$script:Deferred   = @()   # VT unavailable (quota/offline): retried later
$script:DeferredFirst = $null
$script:yaraWarned = $false
$script:TicksPerSec = [timespan]::TicksPerSecond
# started = not "turned off" any more (On-Off, Setup or sign-in). Cleared FIRST, before the config
# check, so a watcher that then fails shows as "not running" (an error), never as "turned off".
Remove-Item -LiteralPath (Join-Path $LogDir 'turned-off.txt') -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- config load + validation
$script:Config = $null
try { $script:Config = Get-Content (Join-Path $Root 'config.json') -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
$bad = @()
if (-not $Config) { $bad += 'config.json missing or corrupt' }
else {
    foreach ($f in 'gated_extensions', 'executable_extensions', 'yara_logonly_name_tokens', 'yara_malware_name_tokens',
                   'vt_malware_class_tokens', 'vt_nuisance_class_tokens', 'vt_high_signal_tokens') {
        if (-not $Config.$f) { $bad += "$f missing" }
    }
    foreach ($f in 'poll_seconds', 'vt_daily_cap', 'vt_min_interval_sec', 'vt_high_signal_min') {
        $n = 0
        if (-not [int]::TryParse("$($Config.$f)", [ref]$n)) { $bad += "$f must be a whole number (got '$($Config.$f)')" }
    }
    if ($null -ne $Config.upload_enabled -and $Config.upload_enabled -isnot [bool]) {
        $bad += "upload_enabled must be true or false without quotes (got '$($Config.upload_enabled)')"
    }
    # your own skip list (VM folders, dev projects): whole folders FileGate never checks.
    # Absolute folders only, and never a drive root or a whole user profile (that would blind it).
    $Config | Add-Member -NotePropertyName exclude_paths -NotePropertyValue @(@($Config.exclude_paths) | Where-Object { $_ } | ForEach-Object {
        $e = "$_".Trim().ToLower().Replace('/', '\'); if (-not $e.EndsWith('\')) { $e += '\' }; $e }) -Force
    foreach ($e in $Config.exclude_paths) {
        if ($e -notmatch '^[a-z]:\\[^\\]+' -or $e.Contains('\..\') -or $e -match '^[a-z]:\\users\\([^\\]+\\)?$') {
            $bad += "exclude_paths: '$e' is not allowed (use a specific folder like C:\\VMs\\ - not a drive root or a whole user folder)"
        }
    }
    if ($Config.vt_api_key) {
        $Config.vt_api_key = "$($Config.vt_api_key)".Trim()
        if ($Config.vt_api_key -notmatch '^[A-Za-z0-9]{20,}[A-Za-z0-9_-]*$') { $bad += 'vt_api_key malformed' }
    }
}
if ($bad.Count -gt 0) {
    $msg = "FileGate config invalid - watcher exiting: $($bad -join '; ')"
    try { [Diagnostics.EventLog]::WriteEntry('FileGate', $msg, 'Error') } catch { }
    try {
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1EA5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
        $null = $x.SelectSingleNode('//text[1]').AppendChild($x.CreateTextNode('FileGate stopped'))
        $null = $x.SelectSingleNode('//text[2]').AppendChild($x.CreateTextNode($msg))
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show((New-Object Windows.UI.Notifications.ToastNotification -ArgumentList $x))
    } catch { }
    exit 1
}
# settings added in later versions: config.json is never overwritten, so a missing key takes the
# shipped default (config.example.json, installed next to it). An explicit [] in config.json is kept.
if ($Config -and $null -eq $Config.yara_soft_rules) {
    $ex = $null; try { $ex = Get-Content (Join-Path $Root 'config.example.json') -Raw | ConvertFrom-Json } catch { }
    $Config | Add-Member -NotePropertyName yara_soft_rules -NotePropertyValue @($(if ($ex) { $ex.yara_soft_rules })) -Force
}
# clamp numerics; normalize lists (tokens upper-case, extensions/paths lower-case)
$Config.poll_seconds        = [Math]::Max(1, [int]$Config.poll_seconds)
$Config.vt_daily_cap        = [Math]::Max(0, [int]$Config.vt_daily_cap)
$Config.vt_min_interval_sec = [Math]::Max(1, [int]$Config.vt_min_interval_sec)
$Config.vt_high_signal_min  = [Math]::Max(1, [int]$Config.vt_high_signal_min)
# lookups kept for downloads/risky spots: low-risk files share only cap - reserve. Missing in an older
# config.json -> 150; anything unreadable -> 150; clamped to 0..cap
$rsv = 150
if ($null -ne $Config.vt_reserve_high -and -not [int]::TryParse("$($Config.vt_reserve_high)", [ref]$rsv)) { $rsv = 150 }
$Config | Add-Member -NotePropertyName vt_reserve_high -NotePropertyValue ([Math]::Min($Config.vt_daily_cap, [Math]::Max(0, $rsv))) -Force
foreach ($f in 'yara_logonly_name_tokens', 'yara_malware_name_tokens', 'vt_malware_class_tokens', 'vt_nuisance_class_tokens', 'vt_high_signal_tokens') {
    $Config.$f = @($Config.$f | ForEach-Object { "$_".ToUpper() })
}
foreach ($f in 'gated_extensions', 'executable_extensions', 'upload_extensions', 'incomplete_suffixes', 'vt_script_skip_paths', 'vt_signed_skip_paths') {
    if ($null -eq $Config.$f) { $Config | Add-Member -NotePropertyName $f -NotePropertyValue @() -Force }
    $Config.$f = @($Config.$f | ForEach-Object { "$_".ToLower() })
}

# ---------------------------------------------------------------- helpers
function Test-Excluded([string]$p) {
    $l = $p.ToLower()
    foreach ($e in $Config.exclude_paths) { if ($l.StartsWith($e)) { return $true } }
    return $false
}

function Write-Log([string]$level, [string]$msg, $extra = $null) {
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        $line = [ordered]@{ ts = (Get-Date).ToUniversalTime().ToString('o'); level = $level; msg = $msg }
        if ($extra) {
            if ($extra -is [System.Collections.IDictionary]) { foreach ($k in $extra.Keys) { $line[$k] = $extra[$k] } }
            else { foreach ($p in $extra.PSObject.Properties) { $line[$p.Name] = $p.Value } }
        }
        # file context (set while a file is processed): structured path for SIEMs, and on the decision
        # line the creation time + seconds from file creation to verdict (metrics)
        if ($script:LogCtx) {
            if (-not $line.Contains('path')) { $line['path'] = $script:LogCtx.path }
            if ($line.Contains('verdict') -and $script:LogCtx.created) {
                $line['createdUtc'] = $script:LogCtx.created.ToString('o')
                $line['secondsToVerdict'] = [Math]::Round(((Get-Date).ToUniversalTime() - $script:LogCtx.created).TotalSeconds, 1)
            }
        }
        $file = Join-Path $LogDir ('filegate-{0:yyyyMMdd}.jsonl' -f (Get-Date))
        ($line | ConvertTo-Json -Compress -Depth 6) | Add-Content -Path $file -Encoding UTF8
        Get-ChildItem $LogDir -Filter 'filegate-*.jsonl' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-90) } | Remove-Item -ErrorAction SilentlyContinue
    } catch {
        # logger must never die silently: fall back to the Application event log
        try { [Diagnostics.EventLog]::WriteEntry('FileGate', "log write failed: $msg", 'Warning') } catch { }
    }
}

function Send-Toast([string]$title, [string]$msg) {
    try {
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1EA5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
        $null = $x.SelectSingleNode('//text[1]').AppendChild($x.CreateTextNode($title))
        $null = $x.SelectSingleNode('//text[2]').AppendChild($x.CreateTextNode($msg))
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show((New-Object Windows.UI.Notifications.ToastNotification -ArgumentList $x))
    } catch { Write-Log 'warn' "toast failed: $($_.Exception.Message)" }
}

function ConvertTo-Hashtable($o) {
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-Hashtable $p.Value }
        return $h
    } else { return $o }
}

function Save-State {
    try {
        $tmp = $StatePath + '.tmp'
        @{
            bookmark   = [long]$script:State.bookmark
            vt         = @{ day = $script:vtDay; n = [int]$script:vtCount }
            cache      = $script:State.cache
            pending    = $script:Pending
            vtPoll     = $script:VtPoll
            retryQueue = $script:RetryQueue
            deferred   = $script:Deferred
            vtQueue    = $script:VtQueue
        } | ConvertTo-Json -Depth 8 | Set-Content -Path $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $StatePath -Force
    } catch { Write-Log 'warn' "state save failed: $($_.Exception.Message)" }
}

function Get-BasePath([string]$p) {
    # Event 15 TargetFilename carries the stream name: "file.exe:Zone.Identifier".
    # Strip the stream suffix (colon after index 1; index 1 is the drive colon).
    $i = $p.LastIndexOf(':')
    if ($i -gt 1) { return $p.Substring(0, $i) }
    return $p
}

function Get-FinalName([string]$p) {
    # "setup.exe.!qB" -> "setup.exe": download managers write under a temp suffix, then
    # RENAME (no Event 11, often no MOTW). Gate on - and later process - the final name.
    $l = $p.ToLower()
    foreach ($s in $Config.incomplete_suffixes) { if ($l.EndsWith($s)) { return $p.Substring(0, $p.Length - $s.Length) } }
    return $p
}

function Get-EventField($ev, [string]$name) {
    try {
        $x = [xml]$ev.ToXml()
        ($x.Event.EventData.Data | Where-Object { $_.Name -eq $name }).'#text'
    } catch { $null }
}

function Test-WriterFree([string]$p) {
    # FileShare.Read denies writers: the open fails with a sharing violation while ANY process
    # still holds the file for writing - a real "download finished" signal (torrents included).
    try { $s = [IO.File]::Open($p, 'Open', 'Read', 'Read'); $s.Dispose(); return $true } catch { return $false }
}

function Get-ReparseTag([string]$p) {
    # NTFS reparse tag via in-box fsutil (no Add-Type: compiling C# would write a DLL to %TEMP%,
    # which an elevated process must not load). First 0x######## in the output = the tag; locale-proof.
    $o = & "$env:SystemRoot\System32\fsutil.exe" reparsepoint query $p 2>$null
    $m = [regex]::Match(($o -join "`n"), '0x([0-9a-fA-F]{8})')
    if ($m.Success) { return [Convert]::ToUInt32($m.Groups[1].Value, 16) }
    return $null
}

function Test-ReparseFree([string]$p) {
    # $true when neither the file nor any parent directory is a junction / symlink / mount point.
    # Only these REDIRECT a path. OneDrive folders and files are reparse points too (cloud-file tag)
    # but don't redirect - rejecting every ReparsePoint would refuse to quarantine anything in OneDrive.
    # Checked from the drive root DOWN: looking at a deeper path first would already go through a
    # linked folder above it (a directory symlink to \\server\share = network access + login sent).
    $script:ReparseMissing = $false
    $chain = New-Object System.Collections.Generic.List[string]
    $cur = $p
    while ($cur) {
        $chain.Insert(0, $cur)
        $parent = Split-Path -Parent $cur
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    foreach ($cur in $chain) {
        try {
            $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                if ($item.LinkType -eq 'Junction' -or $item.LinkType -eq 'SymbolicLink') { return $false }
                # Belt and braces for link types LinkType doesn't name (it does report Volume-GUID junctions
                # as Junction - verified). Ask the tag:
                # name-surrogate bit 0x20000000 = redirects (junction 0xA0000003, symlink 0xA000000C);
                # OneDrive cloud tags (0x9000701a) have it clear. Unreadable tag -> treat as a link.
                $tag = Get-ReparseTag $cur
                if ($null -eq $tag -or ($tag -band 0x20000000)) { return $false }
            }
        } catch {
            # tells callers "gone" apart from "a link" (Get-Item reads the entry itself, never follows it)
            $script:ReparseMissing = $_.Exception -is [Management.Automation.ItemNotFoundException]
            return $false
        }
    }
    return $true
}

function Get-PrivateDir {
    # Admin+SYSTEM-only scratch dir. The install dir is Users:read, so the API-key header file
    # and upload copies must never sit directly in $Root.
    $d = Join-Path $Root '.private'
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        & "$env:SystemRoot\System32\icacls.exe" $d /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not lock $d (exit $LASTEXITCODE)" }
    }
    return $d
}

function Test-Motw([string]$p) {
    # mark-of-the-web: came from the internet (browser, mail, chat, most download managers)
    # try/catch: on a vanished drive (USB pulled) -Stream is not even bound and throws terminating
    try { [bool](Get-Item -LiteralPath $p -Stream 'Zone.Identifier' -ErrorAction Stop) } catch { $false }
}

function Get-AllowList {
    # sha256 hashes the user restored (Restore.ps1 writes; admin-only file)
    $h = @{}
    try {
        if (Test-Path -LiteralPath $AllowPath) {
            (Get-Content -LiteralPath $AllowPath -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name.ToLower()] = $true }
        }
    } catch { Write-Log 'warn' "allowlist unreadable: $($_.Exception.Message)" }
    return $h
}

# ---------------------------------------------------------------- VirusTotal
function Update-Heartbeat {
    # a VT queue (one lookup per vt_min_interval_sec) can keep the main loop busy for many minutes:
    # keep status.json fresh meanwhile, or the app and tray call a working watcher "stuck" after 10 min
    if ([datetime]::UtcNow.Ticks - $script:statusTicks -le 30 * $TicksPerSec) { return }
    $ctx = $script:LogCtx; $script:LogCtx = $null   # a status warning is not about the file being checked
    try { Write-Status } finally { $script:LogCtx = $ctx }
    $script:statusTicks = [datetime]::UtcNow.Ticks
}

function Invoke-Vt([string]$method, [string]$url) {
    # returns: parsed object | 'NotFound' | $null (quota/error/give up)
    if (-not $Config.vt_api_key) { return $null }
    $today = (Get-Date).ToString('yyyyMMdd')
    if ($script:vtDay -ne $today) { $script:vtDay = $today; $script:vtCount = 0 }
    if ($script:vtCount -ge $Config.vt_daily_cap) { return $null }
    while (((Get-Date) - $script:lastVt).TotalSeconds -lt $Config.vt_min_interval_sec) { Update-Heartbeat; Start-Sleep -Seconds 1 }
    try {
        $r = Invoke-RestMethod -Method $method -Uri $url -Headers @{ 'x-apikey' = $Config.vt_api_key } -TimeoutSec 30
        $script:vtCount++; $script:lastVt = Get-Date
        return $r
    } catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        if ($code -eq 404) { $script:vtCount++; $script:lastVt = Get-Date; return 'NotFound' }
        if ($code -eq 429) {
            # cap the backoff: a daily-quota 429 says "retry at midnight" - must not freeze the loop for hours
            $retry = 60
            try { $retry = [int]$_.Exception.Response.Headers['Retry-After'] } catch { }
            $script:lastVt = (Get-Date).AddSeconds([Math]::Min($retry + 5, 120))
            Write-Log 'warn' "vt 429: backing off $([Math]::Min($retry + 5, 120))s"
            return $null
        }
        Write-Log 'warn' "vt error $code $($_.Exception.Message)"
        return $null
    }
}

function Get-VtClass([string]$result) {
    # 'malware' | 'nuisance' | 'other'. Malware tokens win over nuisance tokens.
    # Malware tokens of 5+ letters also match INSIDE a token (RANSOMWARE, INFOSTEALER,
    # COINMINER, TROJANDOWNLOADER) - that direction is fail-safe. Short ones (RAT, PSW, SPY)
    # match whole tokens only: "RAT" would hit GENERATOR / PIRATE.
    # Nuisance tokens always match whole tokens: "PUP" must not hit Backdoor.Python.Pupy.
    $u = $result.ToUpper()
    # "not-a-virus" tokenizes as NOT/A/VIRUS and would trip VIRUS - Kaspersky's nuisance marker.
    if ($u.Contains('NOT-A-VIRUS') -or $u.Contains('NOTAVIRUS')) { return 'nuisance' }
    $toks = @($u -split '[^A-Z0-9]+' | Where-Object { $_ })
    foreach ($t in $Config.vt_malware_class_tokens) {
        foreach ($n in $toks) { if ($n -eq $t -or ($t.Length -ge 5 -and $n.Contains($t))) { return 'malware' } }
    }
    foreach ($t in $Config.vt_nuisance_class_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return 'nuisance' } } }
    return 'other'
}

function Test-HighSignal([string]$result) {
    # stealer/ransomware/backdoor/RAT/spyware family names: these quarantine even inside a
    # HackTool-majority verdict (a real KMS activator with a bundled stealer).
    $u = $result.ToUpper()
    # same guard as Get-VtClass: "not-a-virus:Monitor.Win32.KeyLogger" is a nuisance label
    if ($u.Contains('NOT-A-VIRUS') -or $u.Contains('NOTAVIRUS')) { return $false }
    $toks = @($u -split '[^A-Z0-9]+' | Where-Object { $_ })
    foreach ($t in $Config.vt_high_signal_tokens) {
        foreach ($n in $toks) { if ($n -eq $t -or ($t.Length -ge 5 -and $n.Contains($t))) { return $true } }
    }
    return $false
}

function Get-VtVerdict([string]$sha256) {
    $r = Invoke-Vt 'GET' ("https://www.virustotal.com/api/v3/files/$sha256")
    if (-not $r -or $r -is [string]) { return $r }
    $stats = $r.data.attributes.last_analysis_stats
    $classes = @{}
    $high = 0
    foreach ($p in $r.data.attributes.last_analysis_results.PSObject.Properties) {
        $cls = $p.Value.category
        $name = [string]$p.Value.result
        if (($cls -eq 'malicious' -or $cls -eq 'suspicious') -and $name) {
            $b = Get-VtClass $name
            $classes[$b] = 1 + $(if ($classes.ContainsKey($b)) { $classes[$b] } else { 0 })
            if (Test-HighSignal $name) { $high++ }
        }
    }
    @{
        malicious  = [int]$stats.malicious
        suspicious = [int]$stats.suspicious
        classes    = $classes
        highSignal = $high
        permalink  = "https://www.virustotal.com/gui/file/$sha256"
    }
}

function Start-VtUpload([string]$path, [string]$sha256) {
    # returns analysis id | $null. Uses in-box curl.exe (PS 5.1 has no -Form).
    if (-not $Config.upload_enabled) { return $null }
    if ($script:vtCount -ge $Config.vt_daily_cap) { return $null }   # uploads respect the cap too
    try {
        $size = (Get-Item -LiteralPath $path -ErrorAction Stop).Length
        if ($size -gt 32MB) { Write-Log 'info' "vt upload skipped (over 32MB): $path"; return 'too-big' }
        while (((Get-Date) - $script:lastVt).TotalSeconds -lt $Config.vt_min_interval_sec) { Update-Heartbeat; Start-Sleep -Seconds 1 }
        # ALWAYS upload a private copy, and only if it is byte-identical to the file we judged:
        # this elevated process must not read a user path that a junction may now redirect to an
        # admin-only file (it would be published on VT). Fixed name also avoids PS 5.1 -> curl -F
        # quoting failures on spaces/;/, in names.
        if (-not (Test-ReparseFree $path)) { Write-Log 'warn' "vt upload refused - path now goes through a link: $path"; return $null }
        $priv = Get-PrivateDir
        $uploadPath = Join-Path $priv ('upload-' + [guid]::NewGuid().ToString('N'))
        Copy-Item -LiteralPath $path -Destination $uploadPath -Force
        try {
            if ([string](Get-FileHash -LiteralPath $uploadPath -Algorithm SHA256).Hash.ToLower() -ne $sha256) {
                Write-Log 'warn' "vt upload refused - file changed since it was hashed: $path"; return $null
            }
            # header from a file in the admin-only .private\ dir: key never on the command line,
            # never readable by unelevated processes
            $hdrFile = Join-Path $priv ('vt-header-' + [guid]::NewGuid().ToString('N'))
            Set-Content -Path $hdrFile -Value "x-apikey: $($Config.vt_api_key)" -Encoding ASCII
            try {
                # -q FIRST: never read a _curlrc/.curlrc - this curl runs elevated and %APPDATA%/%HOME%
                # are user-writable (a planted config could add a proxy, dump the API key, or write files)
                # --fail-with-body needs curl 7.76+ (Win11 / patched Win10); older curl just fails the upload -> deferred
                $out = & "$env:SystemRoot\System32\curl.exe" -q -s -S --connect-timeout 20 --max-time 300 `
                    --fail-with-body -X POST `
                    -H "@$hdrFile" `
                    -F "file=@$uploadPath" 'https://www.virustotal.com/api/v3/files' 2>$null
                $curlRc = $LASTEXITCODE
            } finally { Remove-Item -LiteralPath $hdrFile -Force -ErrorAction SilentlyContinue }
        } finally { Remove-Item -LiteralPath $uploadPath -Force -ErrorAction SilentlyContinue }
        $script:vtCount++; $script:lastVt = Get-Date
        if ($curlRc -ne 0) { Write-Log 'warn' "vt upload failed (curl exit $curlRc): $path"; return $null }
        $resp = $out | ConvertFrom-Json
        if ($resp.data.id) {
            Write-Log 'info' "vt uploaded: $sha256 (analysis $($resp.data.id))"
            return [string]$resp.data.id
        }
        Write-Log 'warn' "vt upload returned no id: $path"
        return $null
    } catch { Write-Log 'warn' "vt upload failed: $($_.Exception.Message)"; return $null }
}

# ---------------------------------------------------------------- YARA
function Invoke-Yara([string]$path, [string]$bin) {
    # returns @{ ok = $true; hits = @(rule names) }  (hits empty = clean)
    #       | $null = engine/rules unavailable or scan failed (NEVER clean)
    # A wrapper object, because PowerShell turns a returned empty array into $null at the caller -
    # a clean scan would look exactly like a failed one.
    if (-not (Test-Path -LiteralPath $bin)) {
        if (-not $script:yaraWarned) { Write-Log 'warn' "yara rules missing: $bin (YARA layer inactive)"; $script:yaraWarned = $true }
        return $null
    }
    # -a 30: per-scan timeout so a multi-GB .iso cannot hang the loop
    try { $out = & (Join-Path $BinDir 'yara64.exe') '-C' '-a' '30' $bin $path 2>$null }
    catch {
        # yara64.exe missing/unlaunchable: same "unavailable" as a failed scan, so VT still runs
        Write-Log 'warn' "yara could not start: $($_.Exception.Message)"
        $script:yaraOk = $false
        return $null
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Log 'warn' "yara scan failed (exit $LASTEXITCODE): $path - falling through to VT"
        $script:yaraOk = $false
        return $null
    }
    $script:yaraOk = $true
    return @{ ok = $true; hits = @($out | Where-Object { $_ } | ForEach-Object { ($_ -split '\s+')[0] }) }
}

# ---------------------------------------------------------------- quarantine
function Invoke-Quarantine([string]$path, [string]$sha256, [string]$reason, [string]$image, [bool]$isPe = $false) {
    try {
        # the watcher is elevated: refuse to move through a junction/symlink that unelevated code
        # could have swapped in after detection (would move a protected file instead)
        if (-not (Test-ReparseFree $path)) {
            Write-Log 'warn' "QUARANTINE REFUSED - path goes through a reparse point (possible junction attack): $path" @{ verdict = 'quarantine-refused'; sha256 = $sha256; reason = $reason; image = $image }
            Send-Toast 'FileGate: suspicious file NOT quarantined' "$(Split-Path $path -Leaf) - path changed into a link; see logs"
            return $false
        }
        if (-not (Test-Path $QuarDir)) { New-Item -ItemType Directory -Path $QuarDir -Force | Out-Null }
        $leaf = Split-Path $path -Leaf
        # NTFS allows 255 chars per name: an attacker can pick a 250-char name so prefix+suffix overflow
        # and the move fails. Truncate; the full original path lives in the sidecar.
        $short = if ($leaf.Length -gt 80) { $leaf.Substring(0, 80) } else { $leaf }
        # unique per occurrence: two copies of setup.exe from different folders must not share a slot
        $dest = Join-Path $QuarDir ($sha256.Substring(0, 8) + '_' + (Get-Date -Format 'yyyyMMddHHmmssfff') + '_' + $short + '.quarantined')
        # -ErrorAction Stop: a failed move (file in use, e.g. already running) must NOT fall through to a
        # hash of some other file and a false "quarantined" - the catch below reports it
        Move-Item -LiteralPath $path -Destination $dest -ErrorAction Stop
        # from here on the file IS in quarantine: always finish locking + recording it. A new file
        # appearing at the old path is a new Sysmon event and gets its own check.
        $moved = $null
        try {
        # verify we moved the file we judged. If it was swapped between scan and move, KEEP it in
        # quarantine: moving it back into a user path from this elevated process could be redirected
        # by a junction planted meanwhile (admin file overwrite). A file swapped mid-quarantine is
        # suspicious anyway; the user can still release it with Restore.ps1.
        $moved = [string](Get-FileHash -LiteralPath $dest -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        } catch { Write-Log 'warn' "post-move hash failed (Restore re-checks the bytes): $dest" }
        if ($moved -and $moved -ne $sha256) {
            Write-Log 'warn' "file changed between scan and quarantine - kept in quarantine for review: $path" @{ verdict = 'quarantined-swapped'; sha256 = $sha256; movedSha = $moved; image = $image }
            $reason = "$reason - FILE WAS SWAPPED during quarantine (scanned $sha256, moved $moved)"
            $sha256 = $moved
        }
        # A same-volume move keeps the source DACL (user Full Control). /reset drops every ACE and
        # re-inherits from Quarantine\ (Admins+SYSTEM only via Setup). Separate calls: icacls rejects
        # /setowner combined with other operations (exit 87).
        & "$env:SystemRoot\System32\icacls.exe" $dest /reset 2>$null | Out-Null
        $aclOk = ($LASTEXITCODE -eq 0)
        & "$env:SystemRoot\System32\icacls.exe" $dest /setowner '*S-1-5-32-544' 2>$null | Out-Null
        $aclOk = $aclOk -and ($LASTEXITCODE -eq 0)
        if (-not $aclOk) {
            Write-Log 'warn' "QUARANTINE ACL FAILED - file moved but may still be user-accessible: $dest" @{ verdict = 'quarantined-acl-failed'; sha256 = $sha256 }
            Send-Toast 'FileGate: quarantine lock failed' "$leaf was moved but its permissions could not be locked - retrying"
            $script:needRepair = $true
        }
        # sidecar metadata: restore info that survives log rotation; paths are data, never pasted as code
        $sidecar = $dest + '.json'
        try {
        @{
            originalPath    = $path
            sha256          = $sha256
            reason          = $reason
            quarantinedTime = (Get-Date).ToUniversalTime().ToString('o')
            quarantinedPath = $dest
            image           = $image
            # origin check now, not at the next status write: the creating program is often still
            # running, and a running program's file can't be overwritten or deleted
            evidence        = $(try { Get-OriginEvidence $dest $path $image } catch { $null })
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath ($sidecar + '.tmp') -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath ($sidecar + '.tmp') -Destination $sidecar -Force -ErrorAction Stop
        } catch {
            Write-Log 'warn' "quarantine record write failed - will recreate: $sidecar ($($_.Exception.Message))"
            $script:needRepair = $true
        }
        $script:statusTicks = 0   # refresh the app's status on the next loop, not up to 30 s later
        if ($aclOk) { Send-Toast 'FileGate quarantined a file' "$leaf - $reason" }
        Write-Log 'warn' "QUARANTINED: $path" @{
            verdict = $(if ($aclOk) { 'quarantined' } else { 'quarantined-acl-failed' }); sha256 = $sha256; reason = $reason
            quarantinedPath = $dest; image = $image; sidecar = $sidecar; aclLocked = $aclOk
            # static text only: a pasteable line containing the attacker-chosen filename is an injection
            restore = 'elevated PowerShell: run Restore.ps1 in C:\Program Files\FileGate (pick from list)'
        }
        return $true
    } catch {
        Write-Log 'warn' "QUARANTINE FAILED - file still on disk: $path ($($_.Exception.Message))" @{ sha256 = $sha256; reason = $reason; image = $image }
        Send-Toast 'FileGate FAILED to quarantine' "$(Split-Path $path -Leaf) - $reason - still on disk, see logs"
        # e.g. the program is running and holds its own file: try again in 10 min (up to 3 days)
        if (Test-Path -LiteralPath $path) { Add-Deferred $path $image $isPe }
        return $false
    }
}

function Repair-Quarantine {
    # Containment is complete only when every quarantined file is admin-owned with inherited
    # (admin-only) permissions AND has its record. Re-applied at startup and after any failure.
    $script:needRepair = $false
    if (-not (Test-Path -LiteralPath $QuarDir)) { return }
    # -Force: a moved file keeps its Hidden attribute and must not be skipped
    try { $all = @(Get-ChildItem -LiteralPath $QuarDir -Filter '*.quarantined' -File -Force -ErrorAction Stop) }
    catch { $script:needRepair = $true; Write-Log 'warn' "quarantine folder unreadable: $($_.Exception.Message)"; return }
    foreach ($q in $all) {
        & "$env:SystemRoot\System32\icacls.exe" $q.FullName /reset 2>$null | Out-Null
        $ok = ($LASTEXITCODE -eq 0)
        & "$env:SystemRoot\System32\icacls.exe" $q.FullName /setowner '*S-1-5-32-544' 2>$null | Out-Null
        if (-not $ok -or $LASTEXITCODE -ne 0) { $script:needRepair = $true; Write-Log 'warn' "quarantine lock still failing: $($q.FullName)" }
        $sc = $q.FullName + '.json'
        $good = $false
        try { $good = [bool]((Get-Content -LiteralPath $sc -Raw -ErrorAction Stop | ConvertFrom-Json).sha256 -match '^[0-9a-f]{64}$') } catch { }
        if (-not $good) {
            try {
                @{
                    originalPath = ''; reason = 'record lost - recreated by FileGate'; image = ''
                    sha256 = [string](Get-FileHash -LiteralPath $q.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                    quarantinedTime = $q.LastWriteTimeUtc.ToString('o'); quarantinedPath = $q.FullName
                } | ConvertTo-Json | Set-Content -LiteralPath $sc -Encoding UTF8 -ErrorAction Stop
                Write-Log 'warn' "quarantine record recreated: $sc"
            } catch { $script:needRepair = $true }
        }
    }
}

# ---------------------------------------------------------------- classification
function Test-LogOnlyToken([string]$ruleName, [bool]$signed = $false) {
    # yara_soft_rules: exact names of rules shown to hit clean SIGNED software (generic code as a family
    # marker) - for a validly signed file logged and left to VT like a HackTool hit; an unsigned file
    # (a fresh stealer build VT may not know) is quarantined as usual.
    if (@($Config.yara_soft_rules) -contains $ruleName) { return $signed }
    # Token match, not substring. Any malware-class name token => never log-only;
    # a rule like MAL_Cheat_Loader_Stealer must quarantine even though it carries "Cheat".
    $toks = @(($ruleName.ToUpper()) -split '[^A-Z0-9]+')
    foreach ($t in $Config.yara_malware_name_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return $false } } }
    foreach ($t in $Config.yara_logonly_name_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return $true } } }
    return $false
}

function Get-VtAction($v) {
    # 'quarantine' | 'logonly' | 'clean'
    if (-not $v) { return 'clean' }
    # owner policy: stealer/ransomware/backdoor/RAT/spyware names from enough engines quarantine
    # even when most engines call it a HackTool (trojanized crack) - and even below the 3-engine
    # minimum (2 engines naming a stealer is the configured bar). Restorable if trusted.
    if ([int]$v.highSignal -ge $Config.vt_high_signal_min) { return 'quarantine' }
    if (($v.malicious + $v.suspicious) -lt 3) { return 'clean' }
    $nui = if ($v.classes.ContainsKey('nuisance')) { [int]$v.classes['nuisance'] } else { 0 }
    $mal = if ($v.classes.ContainsKey('malware')) { [int]$v.classes['malware'] } else { 0 }
    $oth = if ($v.classes.ContainsKey('other')) { [int]$v.classes['other'] } else { 0 }
    if ($nui -gt ($mal + $oth)) { return 'logonly' }   # nuisance must beat everything else combined
    return 'quarantine'                               # malware-majority, mixed, or unclassifiable -> fail safe
}

function Test-RiskySpot([string]$lowerPath) {
    # user-writable or auto-run spots that sit INSIDE trusted trees (AppData, C:\Windows, ProgramData):
    # never a reason to trust a file. Temp, the C:\Windows dirs any user can drop into (classic
    # AppLocker bypasses), Startup folders (persistence), browser cache, and Downloads/Desktop even
    # deep inside (an archive extracted to Downloads\AppData\Local\... carries no download mark).
    foreach ($w in '\appdata\local\temp\', 'c:\windows\temp\', 'c:\windows\tasks\', 'c:\windows\tracing\', '\spool\drivers\color\',
                   '\start menu\programs\startup\', '\inetcache\', '\downloads\', '\desktop\') {
        if ($lowerPath.Contains($w)) { return $true }
    }
    return $false
}

function Get-VtScope([string]$path, [bool]$isPe) {
    # Which files are worth VT quota (free tier: 4/min, 500/day)? Returns 'vt' or a YARA-only reason.
    #   downloaded (MOTW)                                     -> vt (private hash lookup)
    #   executable, validly signed, in an app-update folder   -> yara-only (Discord/Chrome/Teams updates)
    #   executable otherwise - incl. SIGNED ones in Downloads, Desktop, Temp, USB, torrents
    #     (no MOTW there; stolen code-signing certs are real)  -> vt
    #   script in dev/app-update paths                        -> yara-only (npm install = thousands of .js)
    #   script in Program Files (admin-only; app updates)     -> yara-only (an Acrobat update = ~800 .js)
    #   script anywhere else (Startup, Temp, ...)             -> vt
    if (Test-Motw $path) { return 'vt' }
    $ext = [IO.Path]::GetExtension($path).ToLower()
    $l = $path.ToLower()
    if ($isPe -or @($Config.executable_extensions) -contains $ext) {
        $inUpdateDir = $false
        foreach ($s in $Config.vt_signed_skip_paths) { if ($l.Contains($s)) { $inUpdateDir = $true } }
        if (Test-RiskySpot $l) { $inUpdateDir = $false }
        if ($inUpdateDir) {
            $sig = $null
            try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch { }
            if ($sig -and $sig.Status -eq 'Valid') { return "yara-only (signed app update: $($sig.SignerCertificate.Subject))" }
        }
        return 'vt'
    }
    # a shortcut made on this PC (Recent items, Start menu, Desktop) is unique to it: VT never knows
    # the hash, so a lookup only burns quota and queues real checks behind it. Downloaded .lnk = MOTW above.
    if ($ext -eq '.lnk') { return 'yara-only (local shortcut)' }
    foreach ($s in $Config.vt_script_skip_paths) { if ($l.Contains($s)) { return "yara-only (script in $s)" } }
    # Program Files is admin-only: a script there was put there by an installer/updater (an Acrobat
    # update drops ~800 .js) - one VT lookup each would queue every new file behind them for hours.
    # C:\Windows is NOT included: several of its folders are user-writable.
    # Limit: trusts the default Program Files ACL; a badly installed app with a user-writable folder
    # there would get YARA-only for scripts too. Per-folder ACL check if that ever matters.
    if (-not (Test-RiskySpot $l)) {
        foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | Select-Object -Unique) {
            if ($l.StartsWith($pf.ToLower().TrimEnd('\') + '\')) { return 'yara-only (script in Program Files)' }
        }
    }
    return 'vt'
}

# ---------------------------------------------------------------- per-file pipeline
function Get-CacheVerdict([string]$sha) {
    # value = "verdict|yyyyMMdd". Malware verdicts never expire; VT-unknown expires after 1 day; other
    # verdicts (clean, log-only, yara-only clean) after 7 days, so new detections and rule updates count.
    if (-not $script:State.cache.ContainsKey($sha)) { return $null }
    $v, $d = (([string]$script:State.cache[$sha]) -split '\|')[0, 1]
    if ($v -like '*-quarantined') { return $v }
    $parts = ([string]$script:State.cache[$sha]) -split '\|'
    if ($parts.Count -lt 3 -or $parts[2] -ne [string](Get-RulesStamp)) { $script:State.cache.Remove($sha); return $null }
    $age = 999
    try { $age = ((Get-Date) - [datetime]::ParseExact($d, 'yyyyMMdd', $null)).TotalDays } catch { }
    $ttl = if ($v -like 'vt-unknown*') { 1 } else { 7 }
    if ($age -gt $ttl) { $script:State.cache.Remove($sha); return $null }
    return $v
}

function Get-RulesStamp {
    # rules update = new core.bin (no watcher restart): its write time versions every cached verdict
    try { return (Get-Item -LiteralPath (Join-Path $RulesDir 'core.bin') -ErrorAction Stop).LastWriteTimeUtc.Ticks } catch { return 0 }
}

function Set-CacheVerdict([string]$sha, [string]$verdict, [string]$rulesStamp = (Get-RulesStamp)) {
    $script:State.cache[$sha] = $verdict + '|' + (Get-Date -Format 'yyyyMMdd') + '|' + $rulesStamp
    if ($script:State.cache.Count -gt 1000) {
        # Known limit: simple cap - drop non-malware verdicts on overflow; malware verdicts are kept so
        # a later copy is still re-quarantined instantly. Upgrade to LRU if 1000 malware hashes ever matter.
        $keep = @{}
        foreach ($k in $script:State.cache.Keys) { if ($script:State.cache[$k] -like '*-quarantined*') { $keep[$k] = $script:State.cache[$k] } }
        $script:State.cache = $keep
        Write-Log 'info' "verdict cache capped at 1000: kept $($keep.Count) malware verdicts"
    }
}

function Add-Retry([string]$path, [string]$image, [int]$retries, [bool]$isPe) {
    if ($retries -gt 3) { return }   # Known limit: 3 retries then give up; caller logs the give-up
    $script:RetryQueue += @{ path = $path; image = $image; retries = $retries; isPe = $isPe; dueTicks = [datetime]::UtcNow.Ticks + 15 * $TicksPerSec }
}

function Add-Deferred([string]$path, [string]$image, [bool]$isPe) {
    # VT unreachable or quota spent: no event will ever re-trigger this file, so it waits here
    if (@($script:Deferred | Where-Object { $_.path -eq $path }).Count -gt 0) { return }
    $now = [datetime]::UtcNow.Ticks
    # keep the ORIGINAL first-deferred time across re-tries so the 3-day give-up can trigger
    $first = if ($script:DeferredFirst) { $script:DeferredFirst } else { $now }
    $script:Deferred += @{ path = $path; image = $image; isPe = $isPe; firstTicks = $first; dueTicks = $now + 600 * $TicksPerSec }
}

function Test-VtSlotFree {
    # busy while today's lookup cap is spent, too: files needing VT then wait in the queue (YARA-scanned
    # once) until the day rolls over, instead of cycling through the 10-min deferred retry - which
    # re-ran YARA on every one of them each time (2,000 files after one big update = all-day scanning)
    if ($script:vtDay -eq (Get-Date).ToString('yyyyMMdd') -and $script:vtCount -ge $Config.vt_daily_cap) { return $false }
    ((Get-Date) - $script:lastVt).TotalSeconds -ge $Config.vt_min_interval_sec
}

function Test-RemovableDrive([string]$path) {
    # USB stick, network share/mapped drive, CD: files arrive from outside this PC
    if ($path.StartsWith('\\')) { return $true }
    try { return (New-Object IO.DriveInfo ($path.Substring(0, 3))).DriveType -in 'Removable', 'Network', 'CDRom' } catch { return $false }
}

function Step-Burst([string]$image) {
    # counts files needing VT per creating program in a 10-min window; more than 20 = an install,
    # update or archive unpack. Only orders the VT queue - never decides whether a file is checked.
    $k = ([string]$image).ToLower(); $now = [datetime]::UtcNow.Ticks
    $b = $script:Burst[$k]
    if (-not $b -or $now - [int64]$b.start -gt 600 * $TicksPerSec) { $b = @{ start = $now; n = 0 }; $script:Burst[$k] = $b }
    $b.n++
    return $b.n -gt 20
}

function Get-VtTier([string]$path, [bool]$isPe, [string]$image, [bool]$softHit) {
    # VT queue priority (lower first):
    #   0 YARA HackTool/crack hit: VT decides whether a stealer rides along - front of the line
    #   1 downloaded, risky spot (Downloads, Desktop, Temp, Startup...), USB/network drive,
    #     or an unsigned program elsewhere that is not part of a burst
    #   2 the same risky places, but part of a burst (a 300-file zip unpacked in Downloads)
    #   3 low-risk: scripts and signed programs in ordinary folders, bursts of programs there
    # Tiers 0-2 may use the whole daily cap and wait for tomorrow if it runs out - never skipped.
    # Tier 3 shares cap - vt_reserve_high; once that share is spent it gets YARA's verdict alone.
    if ($softHit) { return 0 }
    $burst = Step-Burst $image
    if ((Test-Motw $path) -or (Test-RiskySpot $path.ToLower()) -or (Test-RemovableDrive $path)) { return $(if ($burst) { 2 } else { 1 }) }
    $ext = [IO.Path]::GetExtension($path).ToLower()
    if (($isPe -or @($Config.executable_extensions) -contains $ext) -and -not $burst) {
        $sig = $null
        try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch { }
        if (-not $sig -or $sig.Status -ne 'Valid') { return 1 }
    }
    return 3
}

function Test-LowShareLeft([switch]$Dequeued) {
    # low-risk files may look up only while TODAY'S TOTAL stays under cap - reserve, so the reserve is
    # still free however the earlier lookups were split. Queued low-risk files count as already spent
    # (one per distinct hash - copies share a lookup); a file just taken off the queue only needs itself.
    $share = [Math]::Max(0, $Config.vt_daily_cap - $Config.vt_reserve_high)
    $used = if ($script:vtDay -eq (Get-Date).ToString('yyyyMMdd')) { [int]$script:vtCount } else { 0 }
    $queued = if ($Dequeued) { 0 } else { @($script:VtQueue | Where-Object { [int]$_.tier -ge 3 } | ForEach-Object { if ($_.sha) { $_.sha } else { $_.path } } | Select-Object -Unique).Count }
    return ($used + $queued) -lt $share
}

function Get-NextVtIndex {
    # lowest tier first, arrival order within a tier (entries from older versions count as tier 1)
    $best = 0; $bt = 99
    for ($k = 0; $k -lt @($script:VtQueue).Count; $k++) {
        $t = if ($null -ne $script:VtQueue[$k].tier) { [int]$script:VtQueue[$k].tier } else { 1 }
        if ($t -lt $bt) { $bt = $t; $best = $k; if ($t -eq 0) { break } }
    }
    return $best
}

function Invoke-VtQueueStep {
    # one queued VT lookup, only when the rate slot is free (never sleeps waiting for it):
    # highest-risk tier first. Afterwards, queued copies with the same hash take that verdict at
    # once (cache hit) - 25 identical helper files from one update cost one lookup.
    if (@($script:VtQueue).Count -gt 0 -and (Test-VtSlotFree)) {
        $i = Get-NextVtIndex
        $q = $script:VtQueue[$i]
        $script:VtQueue = @(for ($k = 0; $k -lt @($script:VtQueue).Count; $k++) { if ($k -ne $i) { $script:VtQueue[$k] } })
        $script:DeferredFirst = if ($q.deferredFirst) { [int64]$q.deferredFirst } else { $null }   # keeps the 3-day give-up
        Process-File $q.path $q.image 0 ([bool]$q.isPe) $q.created -VtNow -Tier $(if ($null -ne $q.tier) { [int]$q.tier } else { 1 }) -Prior $q
        $script:DeferredFirst = $null
        if ($q.sha -and (Get-CacheVerdict ([string]$q.sha))) {
            $same = @($script:VtQueue | Where-Object { $_.sha -eq $q.sha })
            $script:VtQueue = @($script:VtQueue | Where-Object { $_.sha -ne $q.sha })
            foreach ($d in $same) { Process-File $d.path $d.image 0 ([bool]$d.isPe) $d.created -Tier ([int]$d.tier) }   # no -VtNow: a copy changed since re-queues instead of waiting for the slot
        }
    }
}

function Process-File([string]$path, [string]$image, [int]$retries = 0, [bool]$isPe = $false, $created = $null, [switch]$VtNow, [int]$Tier = -1, $Prior = $null) {
    # -VtNow: called from the VT queue with the rate slot free (look up now, don't queue again)
    # -Tier: the queue priority it was given (see Get-VtTier); -1 = work it out here
    # -Prior: its VT queue entry - same bytes under the same rules reuse that YARA scan (no 2nd scan or log row)
    $hold = $null
    Update-Heartbeat   # a burst of hundreds of settled files is checked in one loop pass
    # $created may come back from state.json as text after a restart: accept a date or nothing
    $c = $null
    if ($created -is [datetime]) { $c = $created.ToUniversalTime() }
    elseif ($created) { try { $c = [datetime]::Parse([string]$created, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal,AssumeUniversal') } catch { } }
    $script:LogCtx = @{ path = $path; created = $c }
    try {
        # exclusions apply to queued work too (retries, deferred VT checks, state from before a config change)
        if (Test-Excluded $path) { Write-Log 'info' "excluded (exclude_paths) - not checked: $path" @{ verdict = 'excluded' }; return }
        if (-not (Test-Path -LiteralPath $path)) {
            Write-Log 'info' "vanished before processing (likely Defender): $path" @{ verdict = 'vanished'; image = $image }
            return
        }
        if (-not (Test-ReparseFree $path)) {
            # created in a normal folder, then the folder was swapped for a junction: whatever we'd read
            # now is somewhere else (possibly an admin-only file). Suspicious in itself - alert.
            Write-Log 'warn' "path now goes through a junction/symlink - not read: $path" @{ verdict = 'reparse-refused'; image = $image }
            Send-Toast 'FileGate: suspicious folder swap' "$(Split-Path $path -Leaf) - its folder became a link after creation; see logs"
            return
        }
        $sha = $null
        # Hash and YARA must judge the SAME bytes: keep a handle that denies writers, renames and
        # deletes (FileShare.Read) from the hash until YARA is done. Readers - yara64 - still get in.
        try {
            $hold = [IO.File]::Open($path, 'Open', 'Read', 'Read')
            $sha = [string](Get-FileHash -InputStream $hold -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        }
        catch {
            # sharing violation / mid-write: requeue instead of dropping; count arrives as a parameter
            if ($retries -lt 3) {
                Write-Log 'info' "locked, requeueing (attempt $($retries + 1)/3): $path" @{ image = $image }
                Add-Retry $path $image ($retries + 1) $isPe
            } else {
                Write-Log 'warn' "giving up after 3 locked attempts: $path" @{ image = $image }
            }
            return
        }
        if ((Get-AllowList).ContainsKey($sha)) {
            $hold.Dispose()
            Write-Log 'info' "allowlisted (restored by user): $path" @{ verdict = 'allowlisted'; sha256 = $sha; image = $image }
            return
        }
        $cached = Get-CacheVerdict $sha
        # a local-only verdict must not stand in for a VT check that applies now (key added since,
        # or the same bytes turned up outside the folder that was out of VT scope)
        if ($cached -in 'yara-only-clean', 'yara-logonly' -and $Config.vt_api_key -and (Get-VtScope $path $isPe) -eq 'vt') { $cached = $null }
        # hash-only lookup because uploads were off; they are on now -> look again (and upload)
        if ($cached -eq 'vt-unknown-upload-off' -and $Config.upload_enabled) { $cached = $null }
        if ($cached) {
            $hold.Dispose()
            if ($cached -like '*-quarantined') {
                # known malware again (2nd copy, re-extracted zip): quarantine instantly, no VT quota spent
                $null = Invoke-Quarantine $path $sha "known malware (seen before: $cached)" $image $isPe
                return
            }
            Write-Log 'info' "cached verdict ($cached): $path" @{ verdict = 'cached'; cachedVerdict = $cached; sha256 = $sha; image = $image }
            return
        }

        # --- YARA layer (local, free). $null = engine unavailable/failed -> fall through to VT, never "clean"
        # Record the generation before the scan. VT can finish after an administrator updates the rules.
        $scanRules = [string](Get-RulesStamp)
        $reused = $Prior -and $Prior.yaraOk -eq $true -and [string]$Prior.sha -eq $sha -and [string]$Prior.rules -eq $scanRules
        $yara = if ($reused) { @{ ok = $true; hits = @($Prior.hits) } } else { Invoke-Yara $path (Join-Path $RulesDir 'core.bin') }
        $soft = @(); $hard = @(); $signer = $null
        if ($yara) {
            if (@($yara.hits).Count -gt 0) {
                # read while $hold still denies writers: the signature checked belongs to the scanned bytes
                try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop; if ($sig.Status -eq 'Valid') { $signer = [string]$sig.SignerCertificate.Subject } } catch { }
            }
            $hard = @($yara.hits | Where-Object { -not (Test-LogOnlyToken $_ ([bool]$signer)) })
            $soft = @($yara.hits | Where-Object { Test-LogOnlyToken $_ ([bool]$signer) })
            if (-not $Config.vt_api_key) { $signer = $null }   # no second opinion possible without a key
        }
        $hold.Dispose()   # verdict bytes fixed; the move below needs the file free
        if ($yara) {
            if ($hard.Count -gt 0) {
                $reason = "YARA malware rule: " + ($hard -join ', ')
                if ($signer) {
                    # validly signed: VT gets a second opinion (signed installers do trip single rules).
                    # Allowed ONLY on a definite VT clean; unknown hash (fresh stolen-key build), no quota,
                    # offline -> quarantine as before. Cached 7 days / until a rule update, then re-checked.
                    $v = Get-VtVerdict $sha
                    # stricter than a plain VT 'clean': YARA already matched, so any stealer/RAT name or a
                    # 2nd engine corroborates it. One stray generic engine is tolerated (common on installers).
                    if ($v -and $v -isnot [string] -and [int]$v.highSignal -eq 0 -and ([int]$v.malicious + [int]$v.suspicious) -le 1) {
                        Set-CacheVerdict $sha 'signed-vt-clean' $scanRules
                        $why = "$reason - but validly signed ($signer) and VirusTotal clean ($($v.malicious + $v.suspicious) of its engines flag it)"
                        Write-Log 'warn' "signed file matched YARA, VT clean - allowed: $path" @{ verdict = 'signed-vt-clean'; reason = $why; sha256 = $sha; yara = @($hard); vt = $v.malicious; signer = $signer; image = $image }
                        Send-Toast 'FileGate: signed file allowed' "$(Split-Path $path -Leaf) matched a YARA rule but is signed and VirusTotal-clean; see Activity"
                        return
                    }
                    $reason += " (signed by $signer, but VirusTotal " + $(if ($v -eq 'NotFound') { 'has never seen it' } elseif ($v -and $v -isnot [string]) { "flags it: $($v.malicious + $v.suspicious) engines" } else { 'unavailable' }) + ')'
                }
                # cached even if the move failed: the retry then contains these bytes directly
                Set-CacheVerdict $sha 'yara-quarantined'
                $null = Invoke-Quarantine $path $sha $reason $image $isPe
                return
            }
            if ($soft.Count -gt 0 -and -not $reused) {
                # a HackTool-class local hit is recorded, but VT still gets a say: a crack with a bundled
                # stealer must not be waved through by a weak local label
                Write-Log 'info' "yara log-only hit ($($soft -join ', ')): $path" @{ verdict = 'logged'; sha256 = $sha; yara = @($soft); image = $image }
            }
        } elseif (-not $Config.vt_api_key) {
            # YARA unavailable AND no VT: no verdict - log, do NOT cache
            Write-Log 'warn' "unchecked (yara unavailable, no vt key): $path" @{ verdict = 'unchecked'; sha256 = $sha; image = $image }
            Add-Deferred $path $image $isPe
            return
        }

        # --- VirusTotal layer (only for files in VT scope; YARA ran and was clean, or YARA failed)
        $scope = if ($Config.vt_api_key) { Get-VtScope $path $isPe } else { 'yara-only (no vt key)' }
        $tier = $Tier
        if ($scope -eq 'vt') {
            if ($tier -lt 0) { $tier = Get-VtTier $path $isPe $image ($soft.Count -gt 0) }
            if ($tier -ge 3 -and -not (Test-LowShareLeft -Dequeued:$VtNow)) { $scope = 'yara-only (VT share for low-risk files used up today)' }
        }
        if ($scope -ne 'vt') {
            if ($soft.Count -gt 0) { Set-CacheVerdict $sha 'yara-logonly' $scanRules; return }
            if (-not $yara) {
                # YARA failed and VT not in scope: no verdict - do NOT cache, retry later
                Write-Log 'warn' "unchecked (yara failed, $scope): $path" @{ verdict = 'unchecked'; sha256 = $sha; image = $image }
                Add-Deferred $path $image $isPe
                return
            }
            Set-CacheVerdict $sha 'yara-only-clean' $scanRules
            Write-Log 'info' "yara clean, $scope : $path" @{ verdict = 'clean'; sha256 = $sha; image = $image }
            return
        }
        # same bytes already uploaded and still being analysed: no lookup or 2nd upload - check again in
        # 10 min, by when that analysis has usually cached its verdict for every copy
        if (@($script:VtPoll | Where-Object { $_.sha256 -eq $sha }).Count -gt 0) {
            Write-Log 'info' "same file already uploaded to VT, waiting for its analysis: $path" @{ sha256 = $sha; image = $image }
            Add-Deferred $path $image $isPe
            return
        }
        # rate slot busy (or others already waiting): queue the lookup and move on, so the next file's
        # YARA scan - and any quarantine - doesn't wait behind VT. The queue re-runs this whole check
        # later (file gone, changed or allowlisted by then is handled like any new file).
        if (-not $VtNow -and (@($script:VtQueue).Count -gt 0 -or -not (Test-VtSlotFree))) {
            if (@($script:VtQueue | Where-Object { $_.path -eq $path }).Count -eq 0) {
                $script:VtQueue += @{ path = $path; image = $image; isPe = $isPe; created = $c; deferredFirst = $script:DeferredFirst; tier = $tier; sha = $sha; rules = $scanRules; yaraOk = [bool]$yara; hits = @($(if ($yara) { $yara.hits })) }
            }
            return
        }
        $v = Get-VtVerdict $sha
        if ($v -eq 'NotFound') {
            $ext = [IO.Path]::GetExtension($path).ToLower()
            # upload executables only. Scripts/.reg/.lnk - downloaded or not - get a private hash lookup
            # but are never uploaded: a work script from Slack/email would become public on VT.
            if ($Config.upload_enabled -and (@($Config.upload_extensions) -contains $ext -or $isPe)) {
                $id = Start-VtUpload $path $sha
                if ($id -eq 'too-big') {
                    # permanent: retrying would only burn a VT lookup every 10 min for 3 days
                    if ($yara) { Set-CacheVerdict $sha 'vt-unknown-hash' $scanRules }
                    Write-Log 'info' "vt unknown hash, too big to upload (YARA-only verdict): $path" @{ verdict = 'unknown'; sha256 = $sha; image = $image }
                }
                elseif ($id) { $script:VtPoll += @{ id = $id; path = $path; sha256 = $sha; image = $image; isPe = $isPe; yaraOk = [bool]$yara; rules = $scanRules; addedTicks = [datetime]::UtcNow.Ticks; nextTicks = [datetime]::UtcNow.Ticks + 60 * $TicksPerSec } }
                else { Write-Log 'info' "vt upload deferred (quota/offline): $path" @{ sha256 = $sha; image = $image }; Add-Deferred $path $image $isPe }
            } else {
                $eligible = (@($Config.upload_extensions) -contains $ext -or $isPe)
                if ($yara) { Set-CacheVerdict $sha $(if ($eligible) { 'vt-unknown-upload-off' } else { 'vt-unknown-hash' }) $scanRules }
                Write-Log 'info' "vt unknown hash (not uploaded: $(if ($eligible) { 'uploads off' } else { 'script/non-executable' })): $path" @{ verdict = 'unknown'; sha256 = $sha; image = $image }
            }
            return
        }
        if ($v) {
            $action = Get-VtAction $v
            if ($action -eq 'quarantine') {
                Set-CacheVerdict $sha 'vt-quarantined'   # even if the move fails: retry contains by hash
                $null = Invoke-Quarantine $path $sha "VT: $($v.malicious) engines malicious ($($v.highSignal) stealer/RAT-class)" $image $isPe
                return
            }
            if ($action -eq 'logonly') {
                Write-Log 'info' "vt nuisance-class only (mal=$($v.malicious)): $path" @{ verdict = 'logged'; sha256 = $sha; vt = $v.malicious; classes = $v.classes; image = $image }
                # YARA failed this time -> not a complete check: don't cache, the next sighting runs YARA again
                if ($yara) { Set-CacheVerdict $sha 'vt-logonly' $scanRules }
                return
            }
            if ($yara) { Set-CacheVerdict $sha 'vt-clean' $scanRules }
            Write-Log 'info' "clean (vt malicious=$($v.malicious)): $path" @{ verdict = 'clean'; sha256 = $sha; image = $image }
            return
        }
        # $null: quota exhausted or VT unreachable -> deferred queue, NOT cached
        Write-Log 'info' "vt unavailable, verdict deferred: $path" @{ verdict = 'vt-deferred'; sha256 = $sha; image = $image }
        Add-Deferred $path $image $isPe
    } catch {
        Write-Log 'warn' "process-file error for $path : $($_.Exception.Message)" @{ image = $image }
    } finally { if ($hold) { $hold.Dispose() }; $script:LogCtx = $null }
}

# ---------------------------------------------------------------- VT analysis poll
function Poll-VtAnalyses {
    if ($script:VtPoll.Count -eq 0) { return }
    $still = @()
    $now = [datetime]::UtcNow.Ticks
    foreach ($p in @($script:VtPoll)) {
        if ($now -lt [int64]$p.nextTicks) { $still += $p; continue }
        $script:LogCtx = @{ path = $p.path; created = $null }      # backoff: one query per entry per 2 min
        if (Test-Excluded $p.path) {   # folder excluded since the upload: drop it - no request, no quarantine
            Write-Log 'info' "excluded (exclude_paths) - pending VT analysis dropped: $($p.path)" @{ verdict = 'excluded' }
            continue
        }
        $p.nextTicks = $now + 120 * $TicksPerSec
        $ageSec = ($now - [int64]$p.addedTicks) / $TicksPerSec
        try {
            $r = Invoke-Vt 'GET' ("https://www.virustotal.com/api/v3/analyses/$($p.id)")
            if ($r -eq 'NotFound') {
                Write-Log 'warn' "vt analysis id rejected (404): $($p.id) - dropping $($p.path)"
                continue
            }
            if ($r -and $r.data.attributes.status -eq 'completed') {
                $v = Get-VtVerdict $p.sha256
                if ($v -and $v -ne 'NotFound') {
                    $action = Get-VtAction $v
                    $same = $false
                    if (Test-Path -LiteralPath $p.path) {
                        try { $same = ([string](Get-FileHash -LiteralPath $p.path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() -eq $p.sha256) } catch { }
                    }
                    if ($same -and $action -eq 'quarantine') {
                        Set-CacheVerdict $p.sha256 'vt-quarantined'   # before the move: a failed move retries by hash
                        $null = Invoke-Quarantine $p.path $p.sha256 "VT (post-upload): $($v.malicious) engines malicious ($($v.highSignal) stealer/RAT-class)" $p.image ([bool]$p.isPe)
                    } else {
                        $note = if ($same) { '' } else { ' (file gone or replaced - verdict cached for future copies)' }
                        Write-Log 'info' "vt post-upload $action (mal=$($v.malicious)): $($p.path)$note" @{ verdict = $action; sha256 = $p.sha256; vt = $v.malicious; image = $p.image }
                        # malware always cached; clean/log-only only if YARA also completed under today's rules
                        # (older saved entries lack the fields -> treated as unverified)
                        if ($action -eq 'quarantine') { Set-CacheVerdict $p.sha256 'vt-quarantined' }
                        elseif ($p.yaraOk -eq $true -and [string]$p.rules -eq [string](Get-RulesStamp)) { Set-CacheVerdict $p.sha256 "vt-$action" $p.rules }
                    }
                } elseif ($ageSec -gt 3600) {
                    Write-Log 'warn' "vt analysis verdict unobtainable after 1h: $($p.sha256)"
                } else { $still += $p }
            } elseif ($ageSec -gt 3600) {
                Write-Log 'warn' "vt analysis timed out: $($p.sha256)"
            } else { $still += $p }
        } catch {
            Write-Log 'warn' "vt poll error: $($_.Exception.Message)"
            $still += $p
        }
    }
    $script:LogCtx = $null
    $script:VtPoll = $still
}

# ---------------------------------------------------------------- status for the FileGate app
function Get-QuarId([string]$name) {
    # id the app passes to Restore.ps1: 16 hex chars of SHA-256 over the quarantined FILE NAME.
    # Unique per entry (two copies of one file share a content-hash prefix), and pure hex on a command line.
    $b = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($name.ToLower()))
    return (-join ($b[0..7] | ForEach-Object { $_.ToString('x2') }))
}

function Get-SignerInfo([string]$p) {
    # programs only: a script's signature depends on its extension, which quarantine renames away
    $pe = $false
    try { $fs = [IO.File]::OpenRead($p); try { $pe = ($fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A) } finally { $fs.Dispose() } } catch { return @{ state = 'unreadable' } }
    if (-not $pe) { return @{ state = 'not-program' } }
    try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop } catch { return @{ state = 'unreadable' } }
    $subj = [string]$s.SignerCertificate.Subject
    # publisher = the CA-verified organisation (O=) + country (C=); CN= only when a cert has no O=.
    # Exact comparison, no fuzzy matching: "Overwolf Software LLC" is NOT "Overwolf Ltd".
    # Parsed left to right, one field after another (\G), so a quoted value like OU="Sales, O=X, C=IL"
    # is consumed whole and can't pose as the real O=/C=. Anything unparsed -> no publisher (no guess).
    $rdn = @{}; $pos = 0
    foreach ($m in [regex]::Matches($subj, '\G(?:^|[,+]\s*)([A-Za-z0-9.]+)=(?:"((?:[^"]|"")*)"|([^,+]*))')) {
        $k = $m.Groups[1].Value.ToUpper()
        $v = if ($m.Groups[2].Success) { $m.Groups[2].Value -replace '""', '"' } else { $m.Groups[3].Value.Trim() }
        $rdn[$k] = if ($rdn.ContainsKey($k)) { "$($rdn[$k])|$v" } else { $v }
        $pos = $m.Index + $m.Length
    }
    if ($pos -ne $subj.Length) { $rdn.Clear() }
    $kind = if ($rdn['O']) { 'O' } elseif ($rdn['CN']) { 'CN' } else { '' }
    $org = if ($kind) { [string]$rdn[$kind] } else { '' }
    # tagged O:/CN: so a person's CN never equals some company's O=; empty -> never "same publisher"
    $id = if ($org) { "${kind}:$org|$($rdn['C'])" } else { '' }
    return @{ state = [string]$s.Status; subject = $subj; org = $(if ($org) { $org } else { '(unreadable publisher)' }); id = $id }
}

function Get-OriginEvidence([string]$file, [string]$origPath, [string]$image) {
    # Facts about where a quarantined file came from, for the Quarantine tab. Each line is something
    # checked right now; "can't check" when it couldn't be. ORIGIN, not proof of safety: malware shipped
    # through a vendor's own signed updater (3CX, 2023) passes every one of these.
    $facts = New-Object System.Collections.Generic.List[string]
    $f = Get-SignerInfo $file
    $sigText = { param($i) switch ($i.state) {
        'Valid'        { "signed by $($i.org) - valid ($($i.subject))" }
        'NotSigned'    { 'not signed' }
        'HashMismatch' { 'SIGNATURE BROKEN - changed after it was signed' }
        'not-program'  { 'not a program - signature not checked' }
        'unreadable'   { 'signature could not be read' }
        default        { "signature not trusted by Windows ($($i.state))" }
    } }
    $facts.Add('File: ' + (& $sigText $f))
    $c = $null
    if (-not $image) { $facts.Add('Created by: not recorded') }
    # never touch a network path from this elevated process: it would send this PC's login to that server
    elseif ($image.StartsWith('\\') -or $image -notmatch '^[A-Za-z]:\\' -or $(try { [IO.DriveInfo]::new($image.Substring(0, 1)).DriveType -eq 'Network' } catch { $true })) { $facts.Add($(if ($image.Contains('\')) { "Created by: $image - a network or unusual path, not checked" } else { "Created by: $image (a Windows system process - no program file to check)" })) }
    elseif (-not (Test-ReparseFree $image)) { $facts.Add($(if ($script:ReparseMissing) { "Created by: $image - no longer on disk, can't check it" } else { "Created by: $image - its path now goes through a link, not checked" })) }
    elseif (-not (Test-Path -LiteralPath $image -PathType Leaf)) { $facts.Add("Created by: $image - not a file, can't check it") }
    else { $c = Get-SignerInfo $image; $facts.Add("Created by: $image - " + (& $sigText $c)) }
    $same = $f.state -eq 'Valid' -and $c -and $c.state -eq 'Valid' -and $f.id -and $f.id -eq $c.id
    if ($f.state -eq 'Valid' -and $c -and $c.state -eq 'Valid') {
        $facts.Add($(if ($same) { 'Same publisher as the program that created it' } else { "DIFFERENT publisher from the program that created it ($($f.org) vs $($c.org))" }))
    }
    $motw = Test-Motw $file
    if ($motw) { $facts.Add('Downloaded from the internet (mark-of-the-web)') }
    $l = ([string]$origPath).ToLower(); $place = if ($l) { 'other' } else { 'unknown' }
    if ($l) {
        foreach ($s in @($Config.vt_signed_skip_paths) + 'c:\programdata\') { if ($l.Contains($s)) { $place = 'app' } }
        if (Test-RiskySpot $l) { $place = 'risky' }
        try { if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($origPath)).DriveType -eq 'Removable') { $place = 'risky' } } catch { }
    }
    $facts.Add('Location: ' + $(switch ($place) { 'app' { 'a program/app folder' } 'risky' { 'a download, temp, desktop, startup, browser-cache or removable-drive spot' } 'unknown' { 'unknown (quarantine record was rebuilt)' } default { 'neither a program folder nor a download/temp spot' } }))
    $facts.Add('Checked ' + (Get-Date -Format 'yyyy-MM-dd HH:mm'))
    $summary = if ($f.state -eq 'HashMismatch' -or ($c -and $c.state -eq 'HashMismatch')) { 'Warning signs: a broken signature - do not restore' }
               elseif ($same -and $place -eq 'app' -and -not $motw) { "Matches a normal $($f.org) update (origin only, not proof it's safe)" }
               else { "Doesn't match a normal update - check before restoring" }
    return @{ summary = $summary; facts = @($facts) }
}

function Write-Status {
    # Logs\status.json: read by the unelevated FileGate window (it cannot list the admin-only
    # Quarantine\ itself). Single writer = this elevated watcher; the window only reads.
    try {
        $now = Get-Date
        if (-not $script:rtpTicks -or ($now.Ticks - $script:rtpTicks) -gt 300 * $TicksPerSec) {
            $script:rtp = $null
            try { $script:rtp = [bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { }
            $script:rtpTicks = $now.Ticks
        }
        $q = @(Get-ChildItem -LiteralPath $QuarDir -Filter '*.quarantined' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $m = $null
            try { $m = Get-Content -LiteralPath ($_.FullName + '.json') -Raw | ConvertFrom-Json } catch { }
            # origin evidence: gathered once (also for files quarantined before this version), kept in the record
            if ($m -and -not $m.evidence) {
                try {
                    $m | Add-Member -NotePropertyName evidence -NotePropertyValue (Get-OriginEvidence $_.FullName ([string]$m.originalPath) ([string]$m.image)) -Force
                    $sc = $_.FullName + '.json'
                    $m | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath ($sc + '.tmp') -Encoding UTF8 -ErrorAction Stop
                    Move-Item -LiteralPath ($sc + '.tmp') -Destination $sc -Force -ErrorAction Stop
                } catch { Write-Log 'warn' "origin check failed: $($_.Exception.Message)" }
            }
            [ordered]@{
                id           = Get-QuarId $_.Name             # the ONLY thing the app passes to Restore.ps1
                name         = if ($m -and $m.originalPath) { Split-Path ([string]$m.originalPath) -Leaf } else { $_.Name }
                reason       = if ($m) { [string]$m.reason } else { '' }
                time         = if ($m) { [string]$m.quarantinedTime } else { $_.LastWriteTimeUtc.ToString('o') }
                originalPath = if ($m) { [string]$m.originalPath } else { '' }
                origin       = if ($m -and $m.evidence) { [string]$m.evidence.summary } else { '' }
                originFacts  = if ($m -and $m.evidence) { @($m.evidence.facts | ForEach-Object { [string]$_ }) } else { @() }
            }
        })
        $used = if ($script:vtDay -eq $now.ToString('yyyyMMdd')) { [int]$script:vtCount } else { 0 }
        $tmp = Join-Path $LogDir 'status.json.tmp'
        [ordered]@{
            heartbeat = $now.ToUniversalTime().ToString('o'); version = $FileGateVersion
            defenderRtp = $script:rtp; vtKey = [bool]$Config.vt_api_key; vtUsedToday = $used; vtCap = $Config.vt_daily_cap
            vtReserve = $Config.vt_reserve_high
            sysmon = ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -eq 'Running') -and ($script:channelOk -ne $false)
            yara = (Test-Path -LiteralPath (Join-Path $RulesDir 'core.bin')) -and (Test-Path -LiteralPath (Join-Path $BinDir 'yara64.exe')) -and ($script:yaraOk -eq $true)
            waiting = $script:Pending.Count + @($script:Deferred).Count + @($script:VtPoll).Count + @($script:RetryQueue).Count + @($script:VtQueue).Count
            quarantine = $q
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination (Join-Path $LogDir 'status.json') -Force
    } catch { Write-Log 'warn' "status write failed: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------- stability gate (one pending entry)
function Test-PendingReady($it) {
    # returns 'wait' | 'ready' | 'gone'. Ready = no writer holds the file AND size + write time
    # unchanged across a full poll interval (stable >= 2: the same-iteration check only counts 1).
    if (-not (Test-Path -LiteralPath $it.path)) {
        $final = Get-FinalName $it.path
        if ($final -ne $it.path -and (Test-Path -LiteralPath $final)) {
            # renamed from setup.exe.!qB -> setup.exe. If Event 15/11 already queued the final name,
            # drop this entry so the file is checked (and uploaded) once, not twice.
            if ($script:Pending -and $script:Pending.ContainsKey($final.ToLower())) { return 'dup' }
            $it.path = $final; $it.stable = 0; $it.len = -1
            return 'wait'
        }
        return 'gone'
    }
    $cur = Get-Item -LiteralPath $it.path -ErrorAction SilentlyContinue
    if (-not $cur) { return 'gone' }
    if ([int64]$cur.Length -ne [int64]$it.len -or $cur.LastWriteTimeUtc.Ticks -ne [int64]$it.writeTicks) {
        $it.len = [int64]$cur.Length; $it.writeTicks = $cur.LastWriteTimeUtc.Ticks; $it.stable = 0
        # changing with NO writer holding it (e.g. something re-stamping the write time to dodge the
        # gate): check it now anyway after 10 min, and keep waiting for it to settle as well
        if ($it.len -ge 0 -and (Test-WriterFree $it.path)) {
            $it.churn = [int]$it.churn + 1
            if ($it.churn * $Config.poll_seconds -ge 600) { $it.churn = 0; return 'churn' }
        } else { $it.churn = 0 }
        return 'wait'
    }
    if (-not (Test-WriterFree $it.path)) { $it.stable = 0; return 'wait' }
    $it.stable = [int]$it.stable + 1
    if ($it.stable -ge 2) { return 'ready' }
    return 'wait'
}

# ---------------------------------------------------------------- stability gate step (all pending entries)
function Invoke-PendingStep {
    foreach ($k in @($script:Pending.Keys)) {
        $it = $script:Pending[$k]
        $state = Test-PendingReady $it
        # followed a rename (app.exe.crdownload -> app.exe): re-key under the new name so a later
        # Event 15/11 for app.exe joins this entry instead of queuing a second check
        $nk = ([string]$it.path).ToLower()
        if ($state -ne 'dup' -and $nk -ne $k) {
            $script:Pending.Remove($k)
            if ($script:Pending.ContainsKey($nk)) { continue }   # already queued under the final name
            $script:Pending[$nk] = $it; $k = $nk
        }
        $ageSec = ([datetime]::UtcNow.Ticks - [int64]$it.queuedTicks) / $TicksPerSec
        # Known limit: 24 h ceiling for a file that never settles (e.g. a VM disk in use); checked as-is then
        if ($state -eq 'dup') { $script:Pending.Remove($k); continue }
        if ($state -eq 'churn') {
            Write-Log 'warn' "file keeps changing with no writer for 10 min - checking now: $($it.path)" @{ image = $it.image }
            Process-File $it.path $it.image 0 ([bool]$it.isPe) $it.created; continue
        }
        if ($state -ne 'wait' -or $ageSec -gt 86400) {
            $script:Pending.Remove($k)
            Process-File $it.path $it.image 0 ([bool]$it.isPe) $it.created
        }
    }
}

# ---------------------------------------------------------------- startup
# single instance: exclusive lock in the admin-only .private\ (users can't open it, so they can't squat it)
try {
    $script:InstanceLock = [IO.File]::Open((Join-Path $Root '.private\watcher.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch {
    if ($_.Exception.InnerException.HResult -eq -2147024864 -or $_.Exception.HResult -eq -2147024864) {   # sharing violation
        Write-Log 'info' 'another watcher instance holds the lock - exiting'
        exit 0
    }
    Write-Log 'error' "cannot take the instance lock - not starting: $($_.Exception.Message)"
    exit 1
}
# Logs-readable "alive" signal for the unelevated app/tray (they probe it for a sharing violation).
# Not the instance lock: a user program squatting it only makes the app show "looks stuck" later.
try { $script:LockStream = [IO.File]::Open((Join-Path $Root 'watcher.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
catch { Write-Log 'warn' "watcher.lock held by another process - the app may misreport status: $($_.Exception.Message)" }

# Defender must be the blocking layer - FileGate only gates after the fact
try {
    if (-not (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) {
        Write-Log 'warn' 'Microsoft Defender real-time protection is OFF - FileGate is not a replacement for it'
        Send-Toast 'FileGate: Defender real-time protection is OFF' 'Turn it on in Windows Security (another antivirus may have disabled it).'
    }
} catch { Write-Log 'warn' "could not read Defender status: $($_.Exception.Message)" }

# state init
$script:State = $null
$script:vtDay = ''; $script:vtCount = 0
# first start (no state.json): falls through to 'newest' below - Sysmon history from before FileGate
# (pre-installed Sysmon: up to 64 MB) was never FileGate's to check, and would stall the self-test
try {
    $raw = if (Test-Path -LiteralPath $StatePath) { Get-Content $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json }
    if ($raw -and $null -ne $raw.bookmark) {
        $script:State = @{ bookmark = [long]$raw.bookmark; cache = @{} }
        $script:vtDay = [string]$raw.vt.day
        $script:vtCount = [int]$raw.vt.n
        $raw.cache.PSObject.Properties | ForEach-Object { $script:State.cache[$_.Name] = [string]$_.Value }
        if ($raw.pending)    { foreach ($p in $raw.pending.PSObject.Properties) { $script:Pending[$p.Name] = ConvertTo-Hashtable $p.Value } }
        if ($raw.vtPoll)     { foreach ($e in @($raw.vtPoll))     { $script:VtPoll     += (ConvertTo-Hashtable $e) } }
        if ($raw.retryQueue) { foreach ($e in @($raw.retryQueue)) { $script:RetryQueue += (ConvertTo-Hashtable $e) } }
        if ($raw.deferred)   { foreach ($e in @($raw.deferred))   { $script:Deferred   += (ConvertTo-Hashtable $e) } }
        if ($raw.vtQueue)    { foreach ($e in @($raw.vtQueue))    { $script:VtQueue    += (ConvertTo-Hashtable $e) } }
    }
} catch {
    # corrupt state: keep the evidence, resume from the OLDEST surviving event (over-check, never under-check)
    try { Move-Item -LiteralPath $StatePath -Destination ($StatePath + '.bad') -Force } catch { }
    $oldest = 0
    try { $oldest = [int](Get-WinEvent -LogName $EventLog -Oldest -MaxEvents 1 -ErrorAction Stop).RecordId } catch { }
    $script:State = @{ bookmark = [long][Math]::Max(0, $oldest - 1); cache = @{} }
    Write-Log 'warn' "state.json corrupt - moved to state.json.bad, resuming from oldest event $oldest"
}
if (-not $script:State) {
    $newest = 0
    try { $newest = [int](Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction Stop).RecordId } catch { }
    $script:State = @{ bookmark = [long]$newest; cache = @{} }
    Write-Log 'info' "state initialized; bookmark set to newest record $newest (backlog skipped)"
}

Write-Log 'info' "watcher started (rev $FileGateVersion)"
if (@($Config.exclude_paths).Count) { Write-Log 'info' ("excluded folders (never checked): " + ($Config.exclude_paths -join ', ')) }
Repair-Quarantine
# YARA health starts unverified: one harmless probe so the dashboard reflects a real scan
try { if (Test-Path -LiteralPath (Join-Path $RulesDir 'core.bin')) { $null = Invoke-Yara "$env:SystemRoot\win.ini" (Join-Path $RulesDir 'core.bin') } } catch { $script:yaraOk = $false }
$script:statusTicks = 0

# ---------------------------------------------------------------- main loop
while ($true) {
    try {
        # --- 1. tail new events: 11 create, 15 mark-of-the-web, 29 new PE (any extension)
        $bk = [long]$script:State.bookmark
        $events = @()
        try {
            $xpath = "*[System[(EventID=11 or EventID=15 or EventID=29) and EventRecordID>=$bk]]"
            $events = @(Get-WinEvent -LogName $EventLog -Oldest -FilterXPath $xpath -MaxEvents 200 -ErrorAction Stop)
            $script:channelOk = $true
        } catch {
            # "no events found" is a successful empty read; anything else = the sensor is blind
            $script:channelOk = ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')
        }
        if ($events.Count -gt 0) {
            if ($bk -gt 0 -and $events[0].RecordId -gt ($bk + 1)) {
                Write-Log 'warn' "event log gap (rolled while down): resuming at record $($events[0].RecordId)"
            }
            foreach ($ev in $events) {
                if ($ev.RecordId -le $bk) { continue }
                $path = Get-EventField $ev 'TargetFilename'
                if (-not $path) { continue }
                $path = Get-BasePath $path                 # strip ":Zone.Identifier"
                if ($path.ToLower().StartsWith($SelfRoot) -and -not $path.ToLower().StartsWith($SelfTestDir)) { continue }   # our own files
                if (Test-Excluded $path) { continue }                     # your exclude_paths
                # Recycle Bin noise: deleting a file RENAMES it (no Event 11) and writes a small $I metadata
                # record with the same extension. Skip only those records, only in the real per-volume bin -
                # a "$Recycle.Bin" folder elsewhere, or any other file in the bin, is checked like any file.
                $isPe = ($ev.Id -eq 29)                    # Sysmon saw a PE header: gate regardless of extension
                # (only a plain FileCreate is skipped: an Event 29 means real executable content, never metadata)
                if ($ev.Id -eq 11 -and $path -match '^[a-z]:\\\$recycle\.bin\\[^\\]+\\\$i[^\\]*$') { continue }
                $ext = [IO.Path]::GetExtension((Get-FinalName $path)).ToLower()
                if (-not $isPe -and @($Config.gated_extensions) -notcontains $ext) { continue }
                $img = Get-EventField $ev 'Image'
                $key = $path.ToLower()                     # one entry per path: Event 11 + 15 + 29 for one download = one check
                if ($script:Pending.ContainsKey($key)) {
                    if ($isPe) { $script:Pending[$key].isPe = $true }
                    continue
                }
                $script:Pending[$key] = @{ path = $path; image = $img; isPe = $isPe; len = -1; writeTicks = 0; stable = 0; queuedTicks = [datetime]::UtcNow.Ticks
                                           created = $ev.TimeCreated.ToUniversalTime() }   # when Sysmon saw the file appear
            }
            $script:State.bookmark = [int64]$events[-1].RecordId
        } elseif ($bk -gt 0) {
            $newest = 0
            try { $newest = [int](Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId } catch { }
            if ($newest -gt 0 -and $newest -lt $bk) {
                # cleared: record ids restarted - re-read everything that survived, not just what comes next
                $oldest = 0
                try { $oldest = [int](Get-WinEvent -LogName $EventLog -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId } catch { }
                $nb = [Math]::Max(0, $oldest - 1)
                Write-Log 'warn' "event log cleared/rolled: resetting bookmark $bk -> $nb"
                $script:State.bookmark = [long]$nb
            }
        }

        # --- 2. stability gate (no fixed cutoff: a 2-hour torrent is checked when its writer lets go)
        Invoke-PendingStep

        # --- 3. due retries (locked files) and deferred VT checks
        $now = [datetime]::UtcNow.Ticks
        foreach ($r in @($script:RetryQueue)) {
            if ($now -lt [int64]$r.dueTicks) { continue }
            $script:RetryQueue = @($script:RetryQueue | Where-Object { $_ -ne $r })
            Process-File $r.path $r.image ([int]$r.retries) ([bool]$r.isPe)
        }
        foreach ($d in @($script:Deferred)) {
            if ($now -lt [int64]$d.dueTicks) { continue }
            $script:Deferred = @($script:Deferred | Where-Object { $_ -ne $d })
            if (($now - [int64]$d.firstTicks) / $TicksPerSec -gt 3 * 86400) {
                Write-Log 'warn' "deferred check abandoned after 3 days (VT unavailable): $($d.path)" @{ verdict = 'unchecked'; image = $d.image }
                continue
            }
            $script:DeferredFirst = [int64]$d.firstTicks
            Process-File $d.path $d.image 0 ([bool]$d.isPe)   # re-adds itself to Deferred if VT is still unavailable
            $script:DeferredFirst = $null
        }

        # --- 3b. VT queue (highest risk first; same-hash copies share one lookup)
        Invoke-VtQueueStep

        # --- 4. poll pending VT analyses (backed off per entry)
        Poll-VtAnalyses

        # --- 5. status for the app (every 30 s)
        if ([datetime]::UtcNow.Ticks - $script:statusTicks -gt 30 * $TicksPerSec) {
            if ($script:needRepair) { Repair-Quarantine }
            Write-Status; $script:statusTicks = [datetime]::UtcNow.Ticks
        }

        # --- 6. persist state
        Save-State
    } catch {
        Write-Log 'warn' "loop error: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $Config.poll_seconds
}
