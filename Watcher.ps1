# FileGate Watcher - resident gate for new risky files.
# Tails Sysmon events 11+15, gates each file: YARA local -> VirusTotal cloud -> quarantine.
# Runs at logon via Task Scheduler (RunLevel Highest). VT optional (no key = YARA-only mode).
# Engine: Windows PowerShell 5.1 (WinRT toasts need 5.1; uploads use in-box curl.exe).
#
# rev 2 (post-review): ACL/sidecar restore, IDictionary logging, VT tokenized classification
# with malware precedence, stability gate on LastWriteTimeUtc, retry queue, persisted polls,
# capped 429 backoff, upload daily-cap, loud config failure, stream-suffix stripping for Event 15.

#Requires -Version 5.1
$ErrorActionPreference = 'Continue'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:Root      = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:LogDir    = Join-Path $Root 'Logs'
$script:QuarDir   = Join-Path $Root 'Quarantine'
$script:BinDir    = Join-Path $Root 'bin'
$script:RulesDir  = Join-Path $Root 'rules'
$script:StatePath = Join-Path $Root 'state.json'
$script:EventLog  = 'Microsoft-Windows-Sysmon/Operational'
$script:SelfRoot  = $Root.ToLower() + '\'
$script:lastVt     = [datetime]::MinValue
$script:Pending    = @{}   # dedupe key -> file waiting for stability
$script:VtPoll     = @()  # pending VT analysis polls
$script:RetryQueue = @()  # locked-file retries
$script:yaraWarned = $false

# ---------------------------------------------------------------- config load + validation (SE-3/SE-9)
$script:Config = $null
try { $script:Config = Get-Content (Join-Path $Root 'config.json') -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
$bad = @()
if (-not $Config) { $bad += 'config.json missing or corrupt' }
else {
    if (-not $Config.gated_extensions) { $bad += 'gated_extensions missing' }
    if ($Config.vt_api_key) {
        $Config.vt_api_key = "$($Config.vt_api_key)".Trim()
        if ($Config.vt_api_key -notmatch '^[A-Za-z0-9]{20,}[A-Za-z0-9_-]*$') { $bad += 'vt_api_key malformed (VT disabled until fixed)' }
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
# clamp numerics, uppercase all token lists (SE-2: match must not depend on config casing)
$Config.poll_seconds        = [int][Math]::Max(1,  [int]"$($Config.poll_seconds)")
$Config.vt_daily_cap        = [int][Math]::Max(0,  [int]"$($Config.vt_daily_cap)")
$Config.vt_min_interval_sec = [int][Math]::Max(1,  [int]"$($Config.vt_min_interval_sec)")
foreach ($f in 'yara_logonly_name_tokens', 'yara_malware_name_tokens', 'vt_malware_class_tokens', 'vt_nuisance_class_tokens') {
    $Config.$f = @($Config.$f | ForEach-Object { "$_".ToUpper() })
}
if (-not $Config.upload_extensions) { $Config.upload_extensions = @() }

# ---------------------------------------------------------------- helpers
function Write-Log([string]$level, [string]$msg, $extra = $null) {
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        $line = [ordered]@{ ts = (Get-Date).ToUniversalTime().ToString('o'); level = $level; msg = $msg }
        if ($extra) {
            if ($extra -is [System.Collections.IDictionary]) { foreach ($k in $extra.Keys) { $line[$k] = $extra[$k] } }   # was: PSObject.Properties (dropped every entry)
            else { foreach ($p in $extra.PSObject.Properties) { $line[$p.Name] = $p.Value } }
        }
        $file = Join-Path $LogDir ('filegate-{0:yyyyMMdd}.jsonl' -f (Get-Date))
        ($line | ConvertTo-Json -Compress -Depth 6) | Add-Content -Path $file -Encoding UTF8
        Get-ChildItem $LogDir -Filter 'filegate-*.jsonl' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } | Remove-Item -ErrorAction SilentlyContinue
    } catch {
        # logger must never die silently (auditor F): fall back to the Application event log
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

function Get-EventField($ev, [string]$name) {
    try {
        $x = [xml]$ev.ToXml()
        ($x.Event.EventData.Data | Where-Object { $_.Name -eq $name }).'#text'
    } catch { $null }
}

# ---------------------------------------------------------------- VirusTotal
function Invoke-Vt([string]$method, [string]$url) {
    # returns: parsed object | 'NotFound' | $null (quota/error/give up)
    if (-not $Config.vt_api_key) { return $null }
    $today = (Get-Date).ToString('yyyyMMdd')
    if ($script:vtDay -ne $today) { $script:vtDay = $today; $script:vtCount = 0 }
    if ($script:vtCount -ge $Config.vt_daily_cap) { return $null }
    while (((Get-Date) - $script:lastVt).TotalSeconds -lt $Config.vt_min_interval_sec) { Start-Sleep -Seconds 1 }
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
    # tokenized match (substring matching mis-bucketed "Backdoor.Python.Pupy" as PUP);
    # malware-class tokens take precedence over nuisance tokens.
    $u = $result.ToUpper()
    # "not-a-virus" tokenizes as NOT/A/VIRUS and would trip the VIRUS malware token -
    # but it is Kaspersky's explicit nuisance marker. Phrase check before tokenizing.
    if ($u.Contains('NOT-A-VIRUS') -or $u.Contains('NOTAVIRUS')) { return 'nuisance' }
    $toks = @(($u) -split '[^A-Z0-9]+')
    foreach ($t in $Config.vt_malware_class_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return 'malware' } } }
    foreach ($t in $Config.vt_nuisance_class_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return 'nuisance' } } }
    return 'other'
}

function Get-VtVerdict([string]$sha256) {
    $r = Invoke-Vt 'GET' ("https://www.virustotal.com/api/v3/files/$sha256")
    if (-not $r -or $r -is [string]) { return $r }
    $stats = $r.data.attributes.last_analysis_stats
    $classes = @{}
    foreach ($p in $r.data.attributes.last_analysis_results.PSObject.Properties) {
        $cls = $p.Value.category
        $name = [string]$p.Value.result
        if (($cls -eq 'malicious' -or $cls -eq 'suspicious') -and $name) {
            $b = Get-VtClass $name
            $classes[$b] = 1 + $(if ($classes.ContainsKey($b)) { $classes[$b] } else { 0 })
        }
    }
    @{
        malicious  = [int]$stats.malicious
        suspicious = [int]$stats.suspicious
        classes    = $classes
        permalink  = "https://www.virustotal.com/gui/file/$sha256"
    }
}

function Start-VtUpload([string]$path, [string]$sha256) {
    # returns analysis id | $null. Uses in-box curl.exe (PS 5.1 has no -Form).
    if (-not $Config.upload_enabled) { return $null }
    if ($script:vtCount -ge $Config.vt_daily_cap) { return $null }   # uploads respect the cap too
    try {
        $size = (Get-Item -LiteralPath $path -ErrorAction Stop).Length
        if ($size -gt 32MB) { Write-Log 'info' "vt upload skipped (over 32MB): $path"; return $null }
        while (((Get-Date) - $script:lastVt).TotalSeconds -lt $Config.vt_min_interval_sec) { Start-Sleep -Seconds 1 }
        # PS 5.1 native quoting cannot carry spaces/;/, through to curl -F (exit 26/56).
        # Copy to a fixed safe name inside the admin-only dir when the real name is risky.
        $uploadPath = $path
        if ($path -match '[^A-Za-z0-9_.\\:\-]') {
            $uploadPath = Join-Path $Root ('.upload-' + [guid]::NewGuid().ToString('N'))
            Copy-Item -LiteralPath $path -Destination $uploadPath -Force
        }
        try {
            # header from file inside the admin-only dir: key never on the process command line
            $hdrFile = Join-Path $Root 'vt-header.tmp'
            Set-Content -Path $hdrFile -Value "x-apikey: $($Config.vt_api_key)" -Encoding ASCII
            try {
                $out = & "$env:SystemRoot\System32\curl.exe" -s -S -X POST `
                    -H "@$hdrFile" `
                    -F "file=@$uploadPath" 'https://www.virustotal.com/api/v3/files' 2>$null
            } finally { Remove-Item -LiteralPath $hdrFile -Force -ErrorAction SilentlyContinue }
        } finally {
            if ($uploadPath -ne $path) { Remove-Item -LiteralPath $uploadPath -Force -ErrorAction SilentlyContinue }
        }
        $script:vtCount++; $script:lastVt = Get-Date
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
    # returns rule-name array (empty = clean) | $null = engine/rules unavailable (NEVER treated as clean)
    if (-not (Test-Path -LiteralPath $bin)) {
        if (-not $script:yaraWarned) { Write-Log 'warn' "yara rules missing: $bin (YARA layer inactive)"; $script:yaraWarned = $true }
        return $null
    }
    $out = & (Join-Path $BinDir 'yara64.exe') '-C' $bin $path 2>$null
    if ($LASTEXITCODE -ne 0) {
        if (-not $script:yaraWarned) { Write-Log 'warn' "yara engine error (exit $LASTEXITCODE) - YARA layer inactive"; $script:yaraWarned = $true }
        return $null
    }
    if ($out) { return @($out | ForEach-Object { ($_ -split '\s+')[0] }) }
    return @()
}

# ---------------------------------------------------------------- quarantine
function Invoke-Quarantine([string]$path, [string]$sha256, [string]$reason, [string]$image) {
    try {
        if (-not (Test-Path $QuarDir)) { New-Item -ItemType Directory -Path $QuarDir -Force | Out-Null }
        $leaf = Split-Path $path -Leaf
        $dest = Join-Path $QuarDir ($sha256.Substring(0, 8) + '_' + $leaf + '.quarantined')
        Move-Item -LiteralPath $path -Destination $dest -Force
        # A same-volume move keeps the Downloads DACL (user Full Control). /reset drops every ACE,
        # explicit ones included, and re-inherits from Quarantine\ (Admins+SYSTEM only via Setup).
        # Separate calls: icacls rejects /setowner combined with other ops (exit 87, re-review R2).
        & icacls.exe $dest /reset 2>$null | Out-Null
        $aclOk = ($LASTEXITCODE -eq 0)
        & icacls.exe $dest /setowner '*S-1-5-32-544' 2>$null | Out-Null
        $aclOk = $aclOk -and ($LASTEXITCODE -eq 0)
        if (-not $aclOk) {
            Write-Log 'warn' "QUARANTINE ACL FAILED - file moved but may still be user-accessible: $dest" @{ verdict = 'quarantined-acl-failed'; sha256 = $sha256 }
            Send-Toast 'FileGate: quarantine lock failed' "$leaf was moved but its permissions could not be locked - see logs"
        }
        # sidecar metadata: restore info that survives log rotation (SE-8); paths are data, never pasted as code
        $sidecar = $dest + '.json'
        @{
            originalPath    = $path
            sha256          = $sha256
            reason          = $reason
            quarantinedTime = (Get-Date).ToUniversalTime().ToString('o')
            quarantinedPath = $dest
            image           = $image
        } | ConvertTo-Json | Set-Content -Path $sidecar -Encoding UTF8
        Send-Toast 'FileGate quarantined a file' "$leaf - $reason"
        $srcDir = Split-Path $path -Parent
        try { Start-MpScan -ScanType CustomScan -ScanPath $srcDir } catch { }
        Write-Log 'warn' "QUARANTINED: $path" @{
            verdict = 'quarantined'; sha256 = $sha256; reason = $reason
            quarantinedPath = $dest; image = $image; sidecar = $sidecar
            aclLocked = $aclOk
            # static text only: a pasteable line containing the attacker-chosen filename is the #1 injection (re-review S1)
            restore = 'elevated: .\Restore.ps1 -File <quarantinedPath>'
        }
        return $true
    } catch {
        Write-Log 'warn' "QUARANTINE FAILED - file still on disk: $path ($($_.Exception.Message))" @{ sha256 = $sha256; reason = $reason; image = $image }
        Send-Toast 'FileGate FAILED to quarantine' "$(Split-Path $path -Leaf) - $reason - still on disk, see logs"
        return $false
    }
}

# ---------------------------------------------------------------- classification
function Test-LogOnlyToken([string]$ruleName) {
    # Token match, not substring. Any malware-class name token => never log-only (SE-1);
    # a rule like MAL_Cheat_Loader_Stealer must quarantine even though it carries "Cheat".
    $toks = @(($ruleName.ToUpper()) -split '[^A-Z0-9]+')
    foreach ($t in $Config.yara_malware_name_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return $false } } }
    foreach ($t in $Config.yara_logonly_name_tokens) { foreach ($n in $toks) { if ($n -eq $t) { return $true } } }
    return $false
}

function Get-VtAction($v) {
    # 'quarantine' | 'logonly' | 'clean'
    if (-not $v) { return 'clean' }
    if (($v.malicious + $v.suspicious) -lt 3) { return 'clean' }
    $nui = if ($v.classes.ContainsKey('nuisance')) { [int]$v.classes['nuisance'] } else { 0 }
    $mal = if ($v.classes.ContainsKey('malware')) { [int]$v.classes['malware'] } else { 0 }
    $oth = if ($v.classes.ContainsKey('other')) { [int]$v.classes['other'] } else { 0 }
    if ($nui -gt ($mal + $oth)) { return 'logonly' }   # nuisance must beat everything else combined
    return 'quarantine'                               # malware-majority, mixed, or unclassifiable -> fail safe
}

# ---------------------------------------------------------------- per-file pipeline
function Set-CacheVerdict([string]$sha, [string]$verdict) {
    $script:State.cache[$sha] = $verdict
    if ($script:State.cache.Count -gt 1000) {
        # ponytail: simple cap - clear cache entirely on overflow (rare; cache is an optimization)
        $script:State.cache = @{}
        Write-Log 'info' 'verdict cache capped at 1000: cleared'
    }
}

function Add-Retry([string]$path, [string]$image, [int]$retries) {
    if ($retries -gt 3) { return }   # ponytail: 3 retries then give up; caller logs the give-up
    $script:RetryQueue += @{ path = $path; image = $image; retries = $retries; dueTicks = [datetime]::UtcNow.Ticks + 150000000 }
}

function Process-File([string]$path, [string]$image, [int]$retries = 0) {
    try {
        if (-not (Test-Path -LiteralPath $path)) {
            Write-Log 'info' "vanished before processing (likely Defender): $path" @{ verdict = 'vanished'; image = $image }
            return
        }
        $sha = $null
        try { $sha = [string](Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() }
        catch {
            # sharing violation / mid-write: requeue instead of dropping (aud #6)
            # count comes in as a parameter: the main loop dequeues before calling, so a queue lookup always found 0 (re-review S2)
            $n = $retries
            if ($n -lt 3) {
                Write-Log 'info' "locked, requeueing (attempt $($n + 1)/3): $path" @{ image = $image }
                Add-Retry $path $image ($n + 1)
            } else {
                Write-Log 'warn' "giving up after 3 locked attempts: $path" @{ image = $image }
            }
            return
        }
        if ($script:State.cache.ContainsKey($sha)) {
            Write-Log 'info' "cached verdict ($($script:State.cache[$sha])): $path" @{ sha256 = $sha; image = $image }
            return
        }

        # --- YARA layer (local, free, instant). $null = engine unavailable -> fall through to VT, never "clean"
        $yaraHits = Invoke-Yara $path (Join-Path $RulesDir 'core.bin')
        if ($null -ne $yaraHits) {
            $hard = @($yaraHits | Where-Object { -not (Test-LogOnlyToken $_) })
            $soft = @($yaraHits | Where-Object { Test-LogOnlyToken $_ })
            if ($hard.Count -gt 0) {
                $ok = Invoke-Quarantine $path $sha ("YARA malware rule: " + ($hard -join ', ')) $image
                if ($ok) { Set-CacheVerdict $sha 'yara-quarantined' }
                return
            }
            if ($soft.Count -gt 0) {
                Write-Log 'info' "yara log-only hit ($($soft -join ', ')): $path" @{ verdict = 'logged'; sha256 = $sha; yara = @($soft); image = $image }
                Set-CacheVerdict $sha 'yara-logonly'
                return
            }
        } elseif (-not $Config.vt_api_key) {
            # YARA unavailable AND no VT: no verdict - log, do NOT cache (aud #8)
            Write-Log 'warn' "unchecked (yara unavailable, no vt key): $path" @{ verdict = 'unchecked'; sha256 = $sha; image = $image }
            return
        }

        # --- VirusTotal layer
        if ($Config.vt_api_key) {
            $v = Get-VtVerdict $sha
            if ($v -eq 'NotFound') {
                $ext = [IO.Path]::GetExtension($path).ToLower()
                if ($Config.upload_enabled -and @($Config.upload_extensions) -contains $ext) {
                    $id = Start-VtUpload $path $sha
                    if ($id) { $script:VtPoll += @{ id = $id; path = $path; sha256 = $sha; addedTicks = [datetime]::UtcNow.Ticks } }
                    else { Write-Log 'info' "vt upload deferred (quota/offline), will retry on next event: $path" @{ sha256 = $sha; image = $image } }
                } else {
                    Set-CacheVerdict $sha 'vt-unknown-hash'
                    Write-Log 'info' "vt unknown hash (not uploadable type): $path" @{ verdict = 'unknown'; sha256 = $sha; image = $image }
                }
                return
            }
            if ($v) {
                $action = Get-VtAction $v
                if ($action -eq 'quarantine') {
                    $ok = Invoke-Quarantine $path $sha "VT: $($v.malicious) engines malicious" $image
                    if ($ok) { Set-CacheVerdict $sha 'vt-quarantined' }
                    return
                }
                if ($action -eq 'logonly') {
                    Write-Log 'info' "vt nuisance-class only (mal=$($v.malicious)): $path" @{ verdict = 'logged'; sha256 = $sha; vt = $v.malicious; classes = $v.classes; image = $image }
                    Set-CacheVerdict $sha 'vt-logonly'
                    return
                }
                Set-CacheVerdict $sha 'vt-clean'
                Write-Log 'info' "clean (vt malicious=$($v.malicious)): $path" @{ verdict = 'clean'; sha256 = $sha; image = $image }
                return
            }
            # $null: quota exhausted or VT unreachable -> deferred, NOT cached (retried on next event)
            Write-Log 'info' "vt unavailable, verdict deferred: $path" @{ verdict = 'vt-deferred'; sha256 = $sha; image = $image }
            return
        }
        # no VT key: YARA-only mode (only reached when YARA actually ran and was clean)
        Set-CacheVerdict $sha 'yara-only-clean'
        Write-Log 'info' "yara-only clean: $path" @{ verdict = 'clean'; sha256 = $sha; image = $image }
    } catch {
        Write-Log 'warn' "process-file error for $path : $($_.Exception.Message)" @{ image = $image }
    }
}

# ---------------------------------------------------------------- VT analysis poll
function Poll-VtAnalyses {
    if ($script:VtPoll.Count -eq 0) { return }
    $still = @()
    foreach ($p in @($script:VtPoll)) {
        $ageSec = ([datetime]::UtcNow.Ticks - [int64]$p.addedTicks) / [timespan]::TicksPerSecond
        if ($ageSec -lt 60) { $still += $p; continue }
        try {
            $r = Invoke-Vt 'GET' ("https://www.virustotal.com/api/v3/analyses/$($p.id)")
            if ($r -eq 'NotFound') {
                Write-Log 'warn' "vt analysis id rejected (404): $($p.id) - dropping $($p.path)"
                continue   # bogus id: drop immediately, never cache, do not poll for an hour
            }
            if ($r -and $r.data.attributes.status -eq 'completed') {
                $v = Get-VtVerdict $p.sha256
                if ($v -and $v -ne 'NotFound') {
                    $action = Get-VtAction $v
                    if (Test-Path -LiteralPath $p.path) {
                        if ($action -eq 'quarantine') {
                            $ok = Invoke-Quarantine $p.path $p.sha256 "VT (post-upload): $($v.malicious) engines malicious" '(vt upload)'
                            if ($ok) { Set-CacheVerdict $p.sha256 'vt-quarantined' }
                        } else {
                            Write-Log 'info' "vt post-upload $action (mal=$($v.malicious)): $($p.path)" @{ verdict = $action; sha256 = $p.sha256; vt = $v.malicious }
                            Set-CacheVerdict $p.sha256 "vt-$action"
                        }
                    } else {
                        Write-Log 'info' "vanished before post-upload verdict: $($p.path)" @{ verdict = 'vanished'; sha256 = $p.sha256 }
                        Set-CacheVerdict $p.sha256 "vt-$action"
                    }
                } else {
                    # verdict fetch failed (quota/transient): keep polling, never cache a no-verdict
                    if ($ageSec -gt 3600) { Write-Log 'warn' "vt analysis verdict unobtainable after 1h: $($p.sha256)" }
                    else { $still += $p }
                }
            } elseif ($ageSec -gt 3600) {
                Write-Log 'warn' "vt analysis timed out: $($p.sha256) - will re-check if the file changes again"
            } else { $still += $p }
        } catch {
            Write-Log 'warn' "vt poll error: $($_.Exception.Message)"
            $still += $p
        }
    }
    $script:VtPoll = $still
}

# ---------------------------------------------------------------- single instance (SE-4)
# A file lock inside the admin-only repo dir: unelevated squatters cannot even open the folder,
# unlike a Global\ mutex any process can pre-create.
try {
    $script:LockStream = [IO.File]::Open((Join-Path $Root 'watcher.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch {
    Write-Log 'info' 'another watcher instance holds the lock - exiting'
    exit 0
}

# ---------------------------------------------------------------- state init
$script:State = $null
$script:vtDay = ''; $script:vtCount = 0
try {
    $raw = Get-Content $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($raw -and $null -ne $raw.bookmark) {
        $script:State = @{ bookmark = [long]$raw.bookmark; cache = @{} }
        $script:vtDay = [string]$raw.vt.day
        $script:vtCount = [int]$raw.vt.n
        $raw.cache.PSObject.Properties | ForEach-Object { $script:State.cache[$_.Name] = [string]$_.Value }
        if ($raw.pending)  { foreach ($p in $raw.pending.PSObject.Properties)  { $script:Pending[$p.Name]  = ConvertTo-Hashtable $p.Value } }
        if ($raw.vtPoll)   { foreach ($e in @($raw.vtPoll))   { $script:VtPoll   += (ConvertTo-Hashtable $e) } }
        if ($raw.retryQueue) { foreach ($e in @($raw.retryQueue)) { $script:RetryQueue += (ConvertTo-Hashtable $e) } }
    }
} catch {
    # corrupt state: keep the evidence, resume from the OLDEST surviving event (over-check, never under-check)
    try { Move-Item -LiteralPath $StatePath -Destination ($StatePath + '.bad') -Force } catch { }
    $oldest = 0
    try { $oldest = [int](Get-WinEvent -LogName $EventLog -Oldest -MaxEvents 1 -ErrorAction Stop).RecordId } catch { }
    $script:State = @{ bookmark = [long]$oldest; cache = @{} }
    Write-Log 'warn' "state.json corrupt - moved to state.json.bad, resuming from oldest event $oldest"
}
if (-not $script:State) {
    $newest = 0
    try { $newest = [int](Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction Stop).RecordId } catch { }
    $script:State = @{ bookmark = [long]$newest; cache = @{} }
    Write-Log 'info' "state initialized; bookmark set to newest record $newest (backlog skipped)"
}

Write-Log 'info' 'watcher started (rev 2)'

# ---------------------------------------------------------------- main loop
while ($true) {
    try {
        # --- 1. tail new events
        $bk = [long]$script:State.bookmark
        $events = @()
        try {
            $xpath = "*[System[(EventID=11 or EventID=15) and EventRecordID>=$bk]]"
            $events = @(Get-WinEvent -LogName $EventLog -Oldest -FilterXPath $xpath -MaxEvents 200 -ErrorAction SilentlyContinue)
        } catch { }
        if ($events.Count -gt 0) {
            if ($bk -gt 0 -and $events[0].RecordId -gt ($bk + 1)) {
                Write-Log 'warn' "event log gap (rolled while down): resuming at record $($events[0].RecordId)"
            }
            foreach ($ev in $events) {
                if ($ev.RecordId -le $bk) { continue }
                $path = Get-EventField $ev 'TargetFilename'
                if (-not $path) { continue }
                $path = Get-BasePath $path                 # strip ":Zone.Identifier" etc.
                if ($path.ToLower().StartsWith($SelfRoot)) { continue }   # our own files
                $ext = [IO.Path]::GetExtension($path).ToLower()
                if (@($Config.gated_extensions) -notcontains $ext) { continue }   # watcher-side gate (Event 15 now matches ALL MOTW writes)
                $img = Get-EventField $ev 'Image'
                try {
                    $item = Get-Item -LiteralPath $path -ErrorAction Stop
                    $key = "$($path.ToLower())|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
                    if (-not $script:Pending.ContainsKey($key)) {
                        $script:Pending[$key] = @{ path = $path; image = $img; len = $item.Length; writeTicks = $item.LastWriteTimeUtc.Ticks; queuedTicks = [datetime]::UtcNow.Ticks; polled = $false }
                    }
                } catch {
                    Write-Log 'info' "vanished before queueing (likely Defender): $path" @{ verdict = 'vanished'; image = $img }
                }
            }
            $script:State.bookmark = [int64]$events[-1].RecordId
        } elseif ($bk -gt 0) {
            $newest = 0
            try { $newest = [int](Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId } catch { }
            if ($newest -gt 0 -and $newest -lt $bk) {
                Write-Log 'warn' "event log cleared/rolled: resetting bookmark $bk -> $newest"
                $script:State.bookmark = [long]$newest
            }
        }

        # --- 2. stability gate: size AND LastWriteTimeUtc unchanged across >= 2 polls (preallocated
        #        torrents keep size constant while streaming, so the write-time check is the real signal)
        foreach ($k in @($script:Pending.Keys)) {
            $it = $script:Pending[$k]
            $queuedSec = ([datetime]::UtcNow.Ticks - [int64]$it.queuedTicks) / [timespan]::TicksPerSecond
            $process = $false
            try {
                $cur = Get-Item -LiteralPath $it.path -ErrorAction Stop
                if ([int64]$cur.Length -eq [int64]$it.len -and $cur.LastWriteTimeUtc.Ticks -eq [int64]$it.writeTicks) {
                    if ($it.polled) { $process = $true }   # matched across two consecutive polls
                } else {
                    $it.len = [int64]$cur.Length
                    $it.writeTicks = $cur.LastWriteTimeUtc.Ticks
                }
            } catch { $process = $true }  # vanished -> let pipeline log it
            if (-not $it.polled) { $it.polled = $true }   # first poll only records
            if ($process -or $queuedSec -gt 300) {
                $script:Pending.Remove($k)
                Process-File $it.path $it.image
            }
        }

        # --- 3. due retries (locked files)
        foreach ($r in @($script:RetryQueue)) {
            if (([datetime]::UtcNow.Ticks - [int64]$r.dueTicks) -lt 0) { continue }
            $script:RetryQueue = @($script:RetryQueue | Where-Object { $_ -ne $r })
            Process-File $r.path $r.image ([int]$r.retries)
        }

        # --- 4. poll pending VT analyses
        Poll-VtAnalyses

        # --- 5. persist state
        Save-State
    } catch {
        Write-Log 'warn' "loop error: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $Config.poll_seconds
}
