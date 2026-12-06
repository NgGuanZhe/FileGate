# FileGate Watcher - resident gate for new risky files.
# Tails Sysmon events 11+15, gates each file: YARA local -> VirusTotal cloud -> quarantine.
# Runs at logon via Task Scheduler. Requires: Sysmon installed with sysmon-filegate.xml,
# bin\yara64.exe, rules\core.bin. VT optional (no key = YARA-only mode).
# Engine: Windows PowerShell 5.1 (WinRT toasts need 5.1; uploads use in-box curl.exe).

#Requires -Version 5.1
$ErrorActionPreference = 'Continue'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:Root      = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:Config    = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
$script:StatePath = Join-Path $Root 'state.json'
$script:LogDir    = Join-Path $Root 'Logs'
$script:QuarDir   = Join-Path $Root 'Quarantine'
$script:BinDir    = Join-Path $Root 'bin'
$script:RulesDir  = Join-Path $Root 'rules'
$script:EventLog  = 'Microsoft-Windows-Sysmon/Operational'
$script:SelfRoot  = $Root.ToLower() + '\'
$script:lastVt    = [datetime]::MinValue
$script:Pending   = @{}   # dedupe key -> info about files waiting for stability
$script:VtPoll    = @()  # pending VT analysis polls

# ---------------------------------------------------------------- single instance
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'FileGateWatcher', [ref]$createdNew)
if (-not $createdNew) { exit 0 }

# ---------------------------------------------------------------- helpers
function Write-Log([string]$level, [string]$msg, $extra = $null) {
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        $line = [ordered]@{ ts = (Get-Date).ToUniversalTime().ToString('o'); level = $level; msg = $msg }
        if ($extra) { foreach ($p in $extra.PSObject.Properties) { $line[$p.Name] = $p.Value } }
        $file = Join-Path $LogDir ('filegate-{0:yyyyMMdd}.jsonl' -f (Get-Date))
        ($line | ConvertTo-Json -Compress -Depth 5) | Add-Content -Path $file -Encoding UTF8
        Get-ChildItem $LogDir -Filter 'filegate-*.jsonl' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-14) } | Remove-Item -ErrorAction SilentlyContinue
    } catch { }
}

function Send-Toast([string]$title, [string]$msg) {
    try {
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1EA5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
        $null = $x.SelectSingleNode('//text[1]').AppendChild($x.CreateTextNode($title))
        $null = $x.SelectSingleNode('//text[2]').AppendChild($x.CreateTextNode($msg))
        $t = New-Object Windows.UI.Notifications.ToastNotification -ArgumentList $x
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($t)
    } catch { Write-Log 'warn' "toast failed: $($_.Exception.Message)" }
}

function Save-State($state) {
    try {
        $tmp = $StatePath + '.tmp'
        $state | ConvertTo-Json -Depth 6 | Set-Content -Path $tmp -Encoding UTF8
        Move-Item -LiteralPath $tmp -Destination $StatePath -Force
    } catch { Write-Log 'warn' "state save failed: $($_.Exception.Message)" }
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
    if ($script:vtCount -ge [int]$Config.vt_daily_cap) { return $null }
    while (((Get-Date) - $script:lastVt).TotalSeconds -lt [int]$Config.vt_min_interval_sec) { Start-Sleep -Seconds 1 }
    try {
        $r = Invoke-RestMethod -Method $method -Uri $url -Headers @{ 'x-apikey' = $Config.vt_api_key } -TimeoutSec 30
        $script:vtCount++; $script:lastVt = Get-Date
        return $r
    } catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        if ($code -eq 404) { $script:vtCount++; $script:lastVt = Get-Date; return 'NotFound' }
        if ($code -eq 429) {
            $retry = 60
            try { $retry = [int]$_.Exception.Response.Headers['Retry-After'] } catch { }
            $script:lastVt = (Get-Date).AddSeconds($retry + 5)
            Write-Log 'warn' "vt 429: backing off $($retry + 5)s"
            return $null
        }
        Write-Log 'warn' "vt error $code $($_.Exception.Message)"
        return $null
    }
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
            $u = $name.ToUpper()
            $bucket = 'other'
            foreach ($t in $Config.vt_nuisance_class_tokens) { if ($u.Contains($t)) { $bucket = 'nuisance'; break } }
            if ($bucket -ne 'nuisance') {
                foreach ($t in $Config.vt_malware_class_tokens) { if ($u.Contains($t)) { $bucket = 'malware'; break } }
            }
            $classes[$bucket] = 1 + $(if ($classes.ContainsKey($bucket)) { $classes[$bucket] } else { 0 })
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
    try {
        $size = (Get-Item -LiteralPath $path -ErrorAction Stop).Length
        if ($size -gt 32MB) { Write-Log 'info' "vt upload skipped (over 32MB): $path"; return $null }
        while (((Get-Date) - $script:lastVt).TotalSeconds -lt [int]$Config.vt_min_interval_sec) { Start-Sleep -Seconds 1 }
        $out = & "$env:SystemRoot\System32\curl.exe" -s -S -X POST `
            -H "x-apikey: $($Config.vt_api_key)" `
            -F "file=@$path" 'https://www.virustotal.com/api/v3/files' 2>$null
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
    # returns array of hit rule names (empty = clean), or $null = engine unavailable
    if (-not (Test-Path $bin)) { return $null }
    try {
        $out = & (Join-Path $BinDir 'yara64.exe') '-C' $bin $path 2>$null
        if ($LASTEXITCODE -eq 0) {
            if ($out) { @($out | ForEach-Object { ($_ -split '\s+')[0] }) } else { @() }
        } else { @() }
    } catch { Write-Log 'warn' "yara failed: $($_.Exception.Message)"; $null }
}

# ---------------------------------------------------------------- quarantine
function Invoke-Quarantine([string]$path, [string]$sha256, [string]$reason) {
    try {
        if (-not (Test-Path $QuarDir)) { New-Item -ItemType Directory -Path $QuarDir -Force | Out-Null }
        $leaf = Split-Path $path -Leaf
        $dest = Join-Path $QuarDir ($sha256.Substring(0, 8) + '_' + $leaf + '.quarantined')
        Move-Item -LiteralPath $path -Destination $dest -Force
        & icacls.exe $dest /inheritance:r /grant '*S-1-5-32-544:(F)' | Out-Null
        Send-Toast 'FileGate quarantined a file' "$leaf - $reason"
        $srcDir = Split-Path $path -Parent
        try { Start-MpScan -ScanType CustomScan -ScanPath $srcDir } catch { }
        $restore = "icacls `"$dest`" /grant `"$env:USERNAME`:(F)`" ; Move-Item `"$dest`" `"$path`""
        Write-Log 'warn' "QUARANTINED: $path" @{
            verdict = 'quarantined'; sha256 = $sha256; reason = $reason
            quarantinedPath = $dest; restore = $restore
        }
        return $true
    } catch {
        Write-Log 'warn' "quarantine failed for $path : $($_.Exception.Message)"
        return $false
    }
}

# ---------------------------------------------------------------- classification
function Test-LogOnlyToken([string]$ruleName) {
    # Token match, not substring: "FIREEYE_RT_Hacktool_MSIL_Rubeus_1" has token
    # "Hacktool" (spared); "HONKER_HOOKMSGINA" must NOT match "KMS" across
    # word boundaries. Tokens = name split on non-alphanumerics.
    $tokens = $ruleName.ToUpper() -split '[^A-Z0-9]+' | Where-Object { $_ }
    foreach ($t in $Config.yara_logonly_name_tokens) {
        foreach ($n in $tokens) { if ($n -eq $t) { return $true } }
    }
    return $false
}

function Get-VtAction($v) {
    # 'quarantine' | 'logonly' | 'clean'
    if (-not $v) { return 'clean' }
    if (($v.malicious + $v.suspicious) -lt 3) { return 'clean' }
    $nui = if ($v.classes.ContainsKey('nuisance')) { $v.classes['nuisance'] } else { 0 }
    $mal = if ($v.classes.ContainsKey('malware')) { $v.classes['malware'] } else { 0 }
    if ($nui -gt $mal) { return 'logonly' }
    return 'quarantine'   # malware-majority or mixed -> safer default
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

function Process-File([string]$path, [string]$image) {
    try {
        if (-not (Test-Path -LiteralPath $path)) {
            Write-Log 'info' "vanished before processing (likely Defender): $path" @{ verdict = 'vanished' }
            return
        }
        $sha = [string](Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        if ($script:State.cache.ContainsKey($sha)) {
            Write-Log 'info' "cached verdict ($($script:State.cache[$sha])): $path"
            return
        }

        # --- YARA layer (local, free, instant)
        $yaraHits = Invoke-Yara $path (Join-Path $RulesDir 'core.bin')
        if ($null -ne $yaraHits) {
            $hard = @($yaraHits | Where-Object { -not (Test-LogOnlyToken $_) })
            $soft = @($yaraHits | Where-Object { Test-LogOnlyToken $_ })
            if ($hard.Count -gt 0) {
                Invoke-Quarantine $path $sha ("YARA malware rule: " + ($hard -join ', '))
                Set-CacheVerdict $sha 'yara-quarantined'
                return
            }
            if ($soft.Count -gt 0) {
                Write-Log 'info' "yara log-only hit ($($soft -join ', ')): $path" @{ verdict = 'logged'; sha256 = $sha; yara = @($soft) }
                Set-CacheVerdict $sha 'yara-logonly'
                return
            }
        }

        # --- VirusTotal layer
        if ($Config.vt_api_key) {
            $v = Get-VtVerdict $sha
            if ($v -eq 'NotFound') {
                $ext = [IO.Path]::GetExtension($path).ToLower()
                if ($Config.upload_enabled -and @($Config.upload_extensions) -contains $ext) {
                    $id = Start-VtUpload $path $sha
                    if ($id) {
                        $script:VtPoll += @{ id = $id; path = $path; sha256 = $sha; added = (Get-Date) }
                    } else { Set-CacheVerdict $sha 'vt-upload-failed' }
                } else { Set-CacheVerdict $sha 'vt-unknown-hash' }
                return
            }
            if ($v) {
                $action = Get-VtAction $v
                if ($action -eq 'quarantine') {
                    Invoke-Quarantine $path $sha "VT: $($v.malicious) engines malicious"
                    Set-CacheVerdict $sha 'vt-quarantined'
                    return
                }
                if ($action -eq 'logonly') {
                    Write-Log 'info' "vt nuisance-class only (mal=$($v.malicious)): $path" @{ verdict = 'logged'; sha256 = $sha; vt = $v.malicious; classes = $v.classes }
                    Set-CacheVerdict $sha 'vt-logonly'
                    return
                }
                Set-CacheVerdict $sha 'vt-clean'
                Write-Log 'info' "clean (vt malicious=$($v.malicious)): $path" @{ verdict = 'clean'; sha256 = $sha }
                return
            }
            # $null: quota exhausted or VT unreachable -> uncached, retried next time the file changes
            Write-Log 'info' "vt unavailable, verdict deferred: $path" @{ verdict = 'vt-deferred'; sha256 = $sha }
            return
        }
        # no VT key: YARA-only mode
        Set-CacheVerdict $sha 'yara-only-clean'
        Write-Log 'info' "yara-only clean: $path" @{ verdict = 'clean'; sha256 = $sha }
    } catch {
        Write-Log 'warn' "process-file error for $path : $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------- VT analysis poll
function Poll-VtAnalyses {
    if ($script:VtPoll.Count -eq 0) { return }
    $still = @()
    foreach ($p in @($script:VtPoll)) {
        $age = ((Get-Date) - $p.added).TotalSeconds
        if ($age -lt 60) { $still += $p; continue }
        try {
            $r = Invoke-Vt 'GET' ("https://www.virustotal.com/api/v3/analyses/$($p.id)")
            if ($r -and $r.data.attributes.status -eq 'completed') {
                # re-fetch file record for the definitive verdict
                $v = Get-VtVerdict $p.sha256
                if ($v -and $v -ne 'NotFound') {
                    $action = Get-VtAction $v
                    if (Test-Path -LiteralPath $p.path) {
                        if ($action -eq 'quarantine') {
                            Invoke-Quarantine $p.path $p.sha256 "VT (post-upload): $($v.malicious) engines malicious"
                            Set-CacheVerdict $p.sha256 'vt-quarantined'
                        } else {
                            Write-Log 'info' "vt post-upload $action (mal=$($v.malicious)): $($p.path)" @{ verdict = $action; sha256 = $p.sha256; vt = $v.malicious }
                            Set-CacheVerdict $p.sha256 "vt-$action"
                        }
                    } else {
                        Write-Log 'info' "vanished before post-upload verdict: $($p.path)" @{ verdict = 'vanished'; sha256 = $p.sha256 }
                        Set-CacheVerdict $p.sha256 "vt-$action"
                    }
                } else {
                    Set-CacheVerdict $p.sha256 'vt-analysis-no-verdict'
                }
            } elseif ($age -gt 3600) {
                Write-Log 'warn' "vt analysis timed out: $($p.sha256)"
                Set-CacheVerdict $p.sha256 'vt-analysis-timeout'
            } else { $still += $p }
        } catch {
            Write-Log 'warn' "vt poll error: $($_.Exception.Message)"
            $still += $p
        }
    }
    $script:VtPoll = $still
}

# ---------------------------------------------------------------- state init
$script:State = $null
try {
    $raw = Get-Content $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($raw -and $null -ne $raw.bookmark) {
        $script:State = @{ bookmark = [long]$raw.bookmark; cache = @{} }
        $script:vtDay = [string]$raw.vt.day
        $script:vtCount = [int]$raw.vt.n
        $raw.cache.PSObject.Properties | ForEach-Object { $script:State.cache[$_.Name] = [string]$_.Value }
    }
} catch { }
if (-not $script:State) {
    $newest = 0
    try { $newest = [int](Get-WinEvent -LogName $EventLog -MaxEvents 1 -ErrorAction Stop).RecordId } catch { }
    $script:State = @{ bookmark = [long]$newest; cache = @{} }
    $script:vtDay = ''; $script:vtCount = 0
    Write-Log 'info' "state initialized; bookmark set to newest record $newest (backlog skipped)"
}

Write-Log 'info' 'watcher started'

# ---------------------------------------------------------------- main loop
while ($true) {
    try {
        # --- 1. tail new events
        $bk = [long]$script:State.bookmark
        $events = $null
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
                if ($path.ToLower().StartsWith($SelfRoot)) { continue }   # our own files
                $img = Get-EventField $ev 'Image'
                try {
                    $item = Get-Item -LiteralPath $path -ErrorAction Stop
                    $key = "$($path.ToLower())|$($item.Length)|$($item.LastWriteTimeUtc.Ticks)"
                    if (-not $script:Pending.ContainsKey($key)) {
                        $script:Pending[$key] = @{ path = $path; image = $img; len = $item.Length; changed = (Get-Date); retries = 0 }
                    }
                } catch {
                    # vanished between event and now
                    Write-Log 'info' "vanished before queueing (likely Defender): $path" @{ verdict = 'vanished' }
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

        # --- 2. stability gate + process
        foreach ($k in @($script:Pending.Keys)) {
            $it = $script:Pending[$k]
            $stable = $false
            try {
                $cur = Get-Item -LiteralPath $it.path -ErrorAction Stop
                if ($cur.Length -eq $it.len) { $stable = $true }
                else { $it.len = $cur.Length; $it.changed = (Get-Date) }
            } catch { $stable = $true }  # vanished -> let pipeline log it
            if ($stable -or ((Get-Date) - $it.changed).TotalSeconds -gt 300) {
                $script:Pending.Remove($k)
                Process-File $it.path $it.image
            }
        }

        # --- 3. poll pending VT analyses
        Poll-VtAnalyses

        # --- 4. persist state
        Save-State @{
            bookmark = [long]$script:State.bookmark
            vt       = @{ day = $script:vtDay; n = [int]$script:vtCount }
            cache    = $script:State.cache
        }
    } catch {
        Write-Log 'warn' "loop error: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds ([int]$Config.poll_seconds)
}
