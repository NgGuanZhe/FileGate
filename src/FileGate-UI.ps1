# FileGate app window - status, activity and quarantine at a glance. Runs UNELEVATED and
# only READS: Logs\status.json (written by the watcher) and the daily JSONL logs.
# The actions, Restore and Delete, launch Restore.ps1 elevated (Windows UAC prompt) with
# 16-hex-char id - never a filename, so a malicious filename cannot inject anything.
# Opened from the Start menu shortcut Setup creates.

#Requires -Version 5.1
param([switch]$NoShow, [switch]$Tray)   # -NoShow: build + fill without displaying (tests); -Tray: notification-area icon

$Root       = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogDir     = Join-Path $Root 'Logs'
$RestoreDir = Join-Path $Root 'Restored'

function Read-Status {
    $p = Join-Path $LogDir 'status.json'
    # one retry: a read can land mid-write (the watcher's replace, Restore's rewrite) and must not
    # flash "looks stuck" in the tray for a tick
    foreach ($attempt in 1, 2) {
        try { if (Test-Path -LiteralPath $p) { $s = Get-Content -LiteralPath $p -Raw; if ($s) { return $s | ConvertFrom-Json } } } catch { }
        if ($attempt -eq 1) { Start-Sleep -Milliseconds 50 }
    }
    return $null
}

function Test-Fresh($st) {
    # status.json is rewritten every 30 s; long VT queues can delay it, so allow 10 min
    if (-not $st -or -not $st.heartbeat) { return $false }
    try { return ((Get-Date).ToUniversalTime() - [datetime]::Parse($st.heartbeat, $null, 'RoundtripKind').ToUniversalTime()).TotalMinutes -lt 10 } catch { return $false }
}

function Test-WatcherRunning($st) {
    # The watcher holds watcher.lock open with no sharing: a sharing violation means it is alive right
    # now; an open that succeeds means nobody holds it. (Unelevated Get-ScheduledTask can't see the task.)
    $lock = Join-Path $Root 'watcher.lock'
    if (Test-Path -LiteralPath $lock) {
        try { ([IO.File]::Open($lock, 'Open', 'Read', 'ReadWrite')).Dispose(); return $false }
        catch { if ($_.Exception.InnerException.HResult -eq -2147024864 -or $_.Exception.HResult -eq -2147024864) { return $true } }
    }
    # fallback: heartbeat (status.json is rewritten every 30 s; long VT queues can delay it)
    if ($st -and $st.heartbeat) {
        try { return ((Get-Date).ToUniversalTime() - [datetime]::Parse($st.heartbeat, $null, 'RoundtripKind').ToUniversalTime()).TotalMinutes -lt 10 } catch { }
    }
    return $false
}

function Get-Health($st, [bool]$running) {
    # one place decides green/orange/red, for the window banner and the tray icon alike
    if (-not $running -and (Test-Path -LiteralPath (Join-Path $LogDir 'turned-off.txt'))) {
        return @{ level = 'paused'; color = '#C62828'; title = 'FileGate is turned off'
                  sub = 'You turned it off - new files are not being checked. Use "FileGate On-Off" (Start menu or the tray icon) to turn it back on; files created meanwhile are checked then.' }
    }
    if (-not $running) {
        return @{ level = 'off'; color = '#C62828'; title = 'FileGate is not running'
                  sub = 'New files are not being checked. If you turned it off, use "FileGate On-Off" in the Start menu. Otherwise sign out and back in, or re-run Setup.' }
    }
    if (-not (Test-Fresh $st)) {
        return @{ level = 'warn'; color = '#EF6C00'; title = 'FileGate looks stuck'
                  sub = 'The watcher is running but has not reported for over 10 minutes. Sign out and back in; check the logs folder.' }
    }
    if ($st.defenderRtp -ne $true) {
        return @{ level = 'warn'; color = '#EF6C00'; title = 'Protected - with a warning'
                  sub = 'Microsoft Defender real-time protection is ' + $(if ($st.defenderRtp -eq $false) { 'off' } else { 'not confirmed' }) + '. FileGate is a second gate, not a replacement.' }
    }
    if ($st.sysmon -ne $true) {   # missing = unknown = not green
        return @{ level = 'warn'; color = '#EF6C00'; title = 'Protected - with a warning'
                  sub = 'Sysmon (the file sensor) is not confirmed running - new files may not be seen. Re-run Setup.' }
    }
    if ($st.yara -ne $true) {
        if ($st.vtKey -eq $true) {
            return @{ level = 'warn'; color = '#EF6C00'; title = 'Protected - with a warning'
                      sub = 'YARA''s last scan failed - only VirusTotal is checking files. A very large file (e.g. an ISO) can time out; this clears on the next scan. If it stays, re-run Setup.' }
        }
        return @{ level = 'warn'; color = '#EF6C00'; title = 'FileGate cannot scan files right now'
                  sub = 'YARA''s last scan failed and there is no VirusTotal key - only Defender is checking files. If it stays, re-run Setup.' }
    }
    return @{ level = 'ok'; color = '#2E7D32'; title = 'You are protected'; sub = 'FileGate is watching new files across the whole computer.' }
}


# ---------------------------------------------------------------- tray icon mode (-Tray)
# A coloured dot in the notification area (green/orange/red, same rules as the window banner).
# Started at sign-in from the Startup folder; unelevated; one per user session.
if ($Tray) {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $created = $false
    $mutex = New-Object Threading.Mutex($true, 'Local\FileGate-Tray', [ref]$created)
    if (-not $created -and -not $NoShow) { return }   # already showing
    function New-ShieldIcon([string]$hex, [string]$mark) {
        # 32x32 shield (Windows scales it to the tray size) with a white symbol
        $b = New-Object Drawing.Bitmap 32, 32
        $g = [Drawing.Graphics]::FromImage($b); $g.SmoothingMode = 'AntiAlias'
        $shield = New-Object Drawing.Drawing2D.GraphicsPath
        $shield.AddLine(16, 1, 29, 5); $shield.AddLine(29, 5, 29, 14)
        $shield.AddBezier(29, 14, 29, 22, 23, 28, 16, 31)
        $shield.AddBezier(16, 31, 9, 28, 3, 22, 3, 14)
        $shield.AddLine(3, 14, 3, 5); $shield.CloseFigure()
        $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.ColorTranslator]::FromHtml($hex))), $shield)
        $g.DrawPath((New-Object Drawing.Pen ([Drawing.Color]::FromArgb(110, 0, 0, 0)), 1.5), $shield)
        $pen = New-Object Drawing.Pen ([Drawing.Color]::White), 3.6
        $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
        $white = New-Object Drawing.SolidBrush ([Drawing.Color]::White)
        switch ($mark) {
            'check' { $g.DrawLines($pen, [Drawing.PointF[]]@((New-Object Drawing.PointF 9.5, 15.5), (New-Object Drawing.PointF 14, 20.5), (New-Object Drawing.PointF 22.5, 10.5))) }
            'bang'  { $g.DrawLine($pen, 16, 8.5, 16, 17); $g.FillEllipse($white, 13.8, 20.5, 4.4, 4.4) }
            'cross' { $g.DrawLine($pen, 11, 10, 21, 20); $g.DrawLine($pen, 21, 10, 11, 20) }
            'pause' { $g.FillRectangle($white, 11, 9, 3.8, 12); $g.FillRectangle($white, 17.2, 9, 3.8, 12) }
        }
        $g.Dispose()
        return [Drawing.Icon]::FromHandle($b.GetHicon())
    }
    $icons = @{ ok = New-ShieldIcon '#2E7D32' 'check'; warn = New-ShieldIcon '#EF6C00' 'bang'
                off = New-ShieldIcon '#C62828' 'cross'; paused = New-ShieldIcon '#C62828' 'pause' }
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $ni = New-Object Windows.Forms.NotifyIcon
    # via headless conhost: no terminal window even when Windows Terminal is the default terminal
    $openApp = { Start-Process "$env:SystemRoot\System32\conhost.exe" -WorkingDirectory $env:SystemRoot -ArgumentList "--headless `"$ps`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File `"$(Join-Path $Root 'FileGate-UI.ps1')`"" }
    $menu = New-Object Windows.Forms.ContextMenuStrip
    [void]$menu.Items.Add('Open FileGate', $null, $openApp)
    [void]$menu.Items.Add('Turn FileGate on / off...', $null, { Start-Process $ps -WorkingDirectory $env:SystemRoot -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $Root 'Toggle.ps1')`"") })
    [void]$menu.Items.Add('Hide this icon (until next sign-in)', $null, { $ni.Visible = $false; [Windows.Forms.Application]::Exit() })
    $ni.ContextMenuStrip = $menu
    $ni.Add_DoubleClick($openApp)
    $script:trayLevel = $null
    $refresh = {
        $st = Read-Status
        $h = Get-Health $st (Test-WatcherRunning $st)
        $ni.Icon = $icons[$h.level]
        $tip = "FileGate: $($h.title)"
        $ni.Text = $tip.Substring(0, [Math]::Min(63, $tip.Length))   # NotifyIcon tooltips max 63 chars
        # pop-up when protection drops (not on the first check, not when it recovers)
        if ($script:trayLevel -and $h.level -ne 'ok' -and $h.level -ne $script:trayLevel) {
            $ni.ShowBalloonTip(8000, 'FileGate', $h.title, $(switch ($h.level) { 'off' { 'Error' } 'paused' { 'Info' } default { 'Warning' } }))
        }
        $script:trayLevel = $h.level
    }
    & $refresh
    if ($NoShow) { "tray=$script:trayLevel tip=$($ni.Text)"; $ni.Dispose(); return }
    $ni.Visible = $true
    $tm = New-Object Windows.Forms.Timer
    $tm.Interval = 2000   # cheap (one small file + a lock probe): toggles show within ~2 s
    $tm.Add_Tick($refresh)
    $tm.Start()
    [Windows.Forms.Application]::Run()
    $ni.Visible = $false; $ni.Dispose()
    $mutex.ReleaseMutex(); $mutex.Dispose()   # held for the icon's whole life = one icon per session
    return
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="FileGate" Width="900" Height="560" MinWidth="700" MinHeight="420"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F4F5F7">
  <DockPanel>
    <Border x:Name="Banner" DockPanel.Dock="Top" Padding="24,18" Background="#2E7D32">
      <StackPanel>
        <TextBlock x:Name="BannerTitle" Text="Checking..." FontSize="24" FontWeight="SemiBold" Foreground="White"/>
        <TextBlock x:Name="BannerSub" Text="" FontSize="13" Foreground="#E8F5E9" Margin="0,4,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </Border>
    <DockPanel DockPanel.Dock="Bottom" Margin="12,8">
      <Button x:Name="BtnRefresh" Content="Refresh" Padding="14,4" DockPanel.Dock="Right"/>
      <Button x:Name="BtnLogs" Content="Open logs folder" Padding="14,4" Margin="0,0,8,0" DockPanel.Dock="Right"/>
      <TextBlock x:Name="Footer" VerticalAlignment="Center" Foreground="#666"/>
    </DockPanel>
    <TabControl Margin="12,12,12,0">
      <TabItem Header="  Status  ">
        <StackPanel Margin="20">
          <TextBlock x:Name="StWatcher"  Margin="0,4"/>
          <TextBlock x:Name="StDefender" Margin="0,4"/>
          <TextBlock x:Name="StVt"       Margin="0,4"/>
          <TextBlock x:Name="StQuar"     Margin="0,4"/>
          <TextBlock x:Name="StWaiting"  Margin="0,4"/>
          <TextBlock x:Name="StToday"    Margin="0,4"/>
          <TextBlock Margin="0,18,0,0" Foreground="#666" TextWrapping="Wrap"
            Text="FileGate checks every new executable, script and installer with YARA rules and VirusTotal, and quarantines malware. It works alongside your antivirus, not instead of it."/>
        </StackPanel>
      </TabItem>
      <TabItem Header="  Activity  ">
        <DockPanel Margin="6">
          <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,6">
            <CheckBox x:Name="ChkRoutine" Content="Show routine checks (clean, already checked, removed before check)" VerticalAlignment="Center"/>
            <TextBlock x:Name="ActCount" Margin="12,0,0,0" VerticalAlignment="Center" Foreground="#666"/>
          </StackPanel>
          <Border DockPanel.Dock="Bottom" Margin="0,8,0,0" Padding="8" Background="#F5F5F5" BorderBrush="#DDD" BorderThickness="1">
            <DockPanel>
              <Button x:Name="BtnActVt" DockPanel.Dock="Right" VerticalAlignment="Top" Margin="8,0,0,0" Padding="10,4" IsEnabled="False"
                      Content="Look up on VirusTotal" ToolTip="Opens this file's VirusTotal page in your browser (sends only its SHA-256 hash)"/>
              <TextBox x:Name="ActFacts" IsReadOnly="True" TextWrapping="Wrap" BorderThickness="0" Background="Transparent" Foreground="#333"
                       MaxHeight="150" VerticalScrollBarVisibility="Auto"
                       Text="Click an entry to see everything FileGate logged about it."/>
            </DockPanel>
          </Border>
        <DataGrid x:Name="GridAct" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column"
                  SelectionMode="Single" GridLinesVisibility="None" AlternatingRowBackground="#F7F7F7">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Time"    Binding="{Binding Time}"   Width="140"/>
            <DataGridTextColumn Header="Result"  Binding="{Binding Result}" Width="170"/>
            <DataGridTextColumn Header="File"    Binding="{Binding File}"   Width="200"/>
            <DataGridTextColumn Header="Details" Binding="{Binding Details}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
        </DockPanel>
      </TabItem>
      <TabItem x:Name="TabQuar" Header="  Quarantine  ">
        <DockPanel Margin="6">
          <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,8,0,0">
            <Button x:Name="BtnSelAll" Content="Select all" Padding="14,4"/>
            <Button x:Name="BtnRestore" Content="Restore selected..." Padding="14,4" Margin="8,0,0,0" IsEnabled="False"/>
            <Button x:Name="BtnDelete" Content="Delete selected permanently..." Padding="14,4" Margin="8,0,0,0" IsEnabled="False" Foreground="#C62828"/>
            <Button x:Name="BtnRestored" Content="Open Restored folder" Padding="14,4" Margin="8,0,0,0"/>
            <TextBlock Margin="12,0,0,0" VerticalAlignment="Center" Foreground="#666" TextWrapping="Wrap" MaxWidth="180"
              Text="Ctrl/Shift-click to pick several."/>
          </StackPanel>
          <Border DockPanel.Dock="Bottom" Margin="0,8,0,0" Padding="8" Background="#F5F5F5" BorderBrush="#DDD" BorderThickness="1">
            <TextBox x:Name="QuarFacts" IsReadOnly="True" TextWrapping="Wrap" BorderThickness="0" Background="Transparent" Foreground="#333"
                     MaxHeight="130" VerticalScrollBarVisibility="Auto"
                     Text="Select a file to see its origin check: who signed it, which program created it, and where it was."/>
          </Border>
          <DataGrid x:Name="GridQuar" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column"
                    SelectionMode="Extended" GridLinesVisibility="None" AlternatingRowBackground="#F7F7F7">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Quarantined" Binding="{Binding Time}"   Width="140"/>
              <DataGridTextColumn Header="File"        Binding="{Binding Name}"   Width="200"/>
              <DataGridTextColumn Header="Why"         Binding="{Binding Reason}" Width="*"/>
              <DataGridTextColumn Header="Origin check" Binding="{Binding Origin}" Width="260"/>
              <DataGridTextColumn Header="Came from"   Binding="{Binding From}"   Width="220"/>
            </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}
$xaml.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object { $n = $_.Attributes['x:Name'].Value; $ui[$n] = $win.FindName($n) }

$Friendly = @{
    'quarantined' = 'Quarantined'; 'quarantined-swapped' = 'Quarantined (swapped)'; 'clean' = 'Clean'
    'logged' = 'Logged (HackTool/PUP)'; 'unknown' = 'Unknown to VirusTotal'; 'vt-deferred' = 'Waiting for VirusTotal'
    'allowlisted' = 'Allowed (you restored it)'; 'vanished' = 'Removed before check'; 'unchecked' = 'Not checked'
    'quarantine-refused' = 'NOT quarantined (link)'; 'reparse-refused' = 'Suspicious folder swap'
    'quarantined-acl-failed' = 'Quarantined (lock failed)'; 'quarantine-aborted' = 'Quarantine aborted'
    'logonly' = 'Logged (HackTool/PUP)'; 'cached' = 'Already checked (same file)'; 'restored' = 'Restored (by you)'; 'deleted' = 'Deleted (by you)'; 'excluded' = 'Skipped (excluded folder)'
    'signed-vt-clean' = 'Allowed (signed, VT clean)'
}

function Get-LocalTime([string]$iso) {
    try { return ([datetime]::Parse($iso, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } catch { return $iso }
}

# everyday outcomes, hidden from Activity unless asked for (the log file keeps everything)
$RoutineVerdicts = @('clean', 'cached', 'vanished')

function Show-Activity($act) {
    $shown = @(if ($ui.ChkRoutine.IsChecked) { $act } else { $act | Where-Object { -not $_.Routine } })
    $keep = if ($ui.GridAct.SelectedItem) { $ui.GridAct.SelectedItem.Key } else { $null }
    # swapping the list fires SelectionChanged (null, then the kept row): mute it, then update the
    # details once - and only if they changed, so text you've highlighted to copy stays highlighted
    $script:Reloading = $true
    try {
        $ui.GridAct.ItemsSource = $shown
        if ($keep) { foreach ($r in $shown) { if ($r.Key -eq $keep) { $ui.GridAct.SelectedItem = $r; break } } }
    } finally { $script:Reloading = $false }
    Update-ActPane
    $ui.ActCount.Text = "Showing $($shown.Count) of $(@($act).Count) recent entries"
}

# Activity details: only what the log line says. Known fields get plain labels; any other field is
# still shown as-is, so nothing logged is hidden.
$ActLabels = [ordered]@{
    path = 'File'; image = 'Created by'; reason = 'Why'; yara = 'YARA rules matched'; vt = 'VirusTotal engines flagging it (malicious)'
    classes = 'VirusTotal threat types'; signer = 'Signed by'; cachedVerdict = 'Earlier verdict reused'; sha256 = 'SHA-256'
    createdUtc = 'File created'; secondsToVerdict = 'Decided after (seconds)'; quarantinedPath = 'Quarantined to'; aclLocked = 'Locked to admins'
    restoredTo = 'Restored to'; movedSha = 'SHA-256 of the file actually moved'; sidecar = 'Quarantine record'
}
function Get-ActDetails($row) {
    $e = $row.Raw
    $fmt = { param($v) if ($v -is [array]) { ($v | ForEach-Object { [string]$_ }) -join ', ' } elseif ($v -is [pscustomobject]) { $v | ConvertTo-Json -Compress -Depth 4 } else { [string]$v } }
    $out = New-Object System.Collections.ArrayList
    [void]$out.Add("$($row.Result)  -  logged $(try { ([datetime]::Parse($e.ts, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { $e.ts })")
    [void]$out.Add("What the log says: $($e.msg)")
    foreach ($k in $ActLabels.Keys) {
        $v = $e.$k
        if ($null -eq $v -or "$v" -eq '') { continue }
        if ($k -eq 'createdUtc') { $v = try { ([datetime]::Parse($v, $null, 'RoundtripKind')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { $v } }
        if ($k -eq 'aclLocked') { $v = if ($v) { 'yes' } else { 'NO' } }
        [void]$out.Add("$($ActLabels[$k]): $(& $fmt $v)")
    }
    foreach ($p in $e.PSObject.Properties) {
        if ($p.Name -in 'ts', 'level', 'msg', 'verdict', 'restore' -or $ActLabels.Contains($p.Name)) { continue }
        [void]$out.Add("$($p.Name): $(& $fmt $p.Value)")
    }
    return ($out -join "`n")
}

function Read-Activity {
    # routine rows (clean/cached/vanished) are most of the log: they get their own cap, so a busy day
    # can't push a quarantine out of view
    $rows = New-Object System.Collections.ArrayList
    $nReal = 0; $nRoutine = 0; $cap = 200
    $files = @(Get-ChildItem -LiteralPath $LogDir -Filter 'filegate-*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 2)
    foreach ($f in $files) {
        $lines = @(Get-Content -LiteralPath $f.FullName -Tail 3000 -ErrorAction SilentlyContinue)
        [array]::Reverse($lines)
        foreach ($l in $lines) {
            # routine quota full: skip those lines before the (slow) JSON parse
            if ($nRoutine -ge $cap -and $l -match '"verdict":"(clean|cached|vanished)"') { continue }
            try { $e = $l | ConvertFrom-Json } catch { continue }
            $verdict = [string]$e.verdict
            $msg = [string]$e.msg
            # only per-file decisions; plain housekeeping lines stay in the raw log
            if (-not $verdict -and $msg -notmatch '^(QUARANTINE|vt |yara |locked|giving up|file keeps)') { continue }
            $routine = $verdict -in $RoutineVerdicts
            if ($routine) { if ($nRoutine -ge $cap) { continue }; $nRoutine++ } else { if ($nReal -ge $cap) { continue }; $nReal++ }
            $file = ''
            if ($e.path) { $file = Split-Path ([string]$e.path) -Leaf }
            elseif ($msg -match '([A-Za-z]:\\[^\r\n]+?)(\s*\(.*\))?$') { $file = Split-Path $Matches[1] -Leaf }
            $result = if ($verdict -and $Friendly.ContainsKey($verdict)) { $Friendly[$verdict] } elseif ($verdict) { $verdict } else { [string]$e.level }
            [void]$rows.Add([pscustomobject]@{ Time = Get-LocalTime $e.ts; Result = $result; File = $file; Details = $(if ($e.reason) { [string]$e.reason } else { $msg })
                                               Routine = $routine; Verdict = $verdict; Raw = $e; Key = "$($e.ts)|$($e.path)|$msg" })
            if ($nReal -ge $cap -and $nRoutine -ge $cap) { return ,$rows.ToArray() }
        }
    }
    return ,$rows.ToArray()
}

function Update-View {
    $st = Read-Status
    $running = Test-WatcherRunning $st
    $act = Read-Activity
    $quar = @(if ($st -and $st.quarantine) { $st.quarantine | ForEach-Object {
        [pscustomobject]@{ Id = [string]$_.id; Time = Get-LocalTime $_.time; Name = [string]$_.name; Reason = [string]$_.reason
                           From = $(if ($_.originalPath) { Split-Path ([string]$_.originalPath) -Parent } else { '' })
                           Origin = $(if ($_.origin) { [string]$_.origin } else { 'Not checked yet' })
                           Facts = @($_.originFacts | ForEach-Object { [string]$_ }) } } })
    $today = (Get-Date).ToString('yyyy-MM-dd')
    $todayRows = @($act | Where-Object { $_.Time -like "$today*" -and $_.Verdict -notin 'restored', 'deleted' })   # your actions aren't checks

    $h = Get-Health $st $running
    $ui.Banner.Background = $h.color; $ui.BannerTitle.Text = $h.title; $ui.BannerSub.Text = $h.sub
    $ui.StWatcher.Text  = 'Watcher:  ' + $(if ($running) { 'running' } else { 'NOT running' }) + $(if ($st) { "   (last update $(Get-LocalTime $st.heartbeat), $($st.version))" } else { '' })
    $ui.StDefender.Text = $(if ($st) { "File sensor (Sysmon):  $(if ($st.sysmon) { 'running' } else { 'NOT running' })     YARA rules:  $(if ($st.yara) { 'loaded' } else { 'MISSING' })`n" } else { '' }) + 'Defender real-time protection:  ' + $(if (-not $st -or $null -eq $st.defenderRtp) { 'unknown' } elseif ($st.defenderRtp) { 'on' } else { 'OFF' })
    $ui.StVt.Text       = 'VirusTotal:  ' + $(if (-not $st) { 'unknown' } elseif (-not $st.vtKey) { 'no API key (YARA-only mode)' } else { "$($st.vtUsedToday) of $($st.vtCap) lookups used today" + $(if ($null -ne $st.vtReserve) { " ($($st.vtReserve) kept for downloads and risky files" + $(if ([int]$st.vtUsedToday -ge [int]$st.vtCap - [int]$st.vtReserve) { '; share for app files used up - those get YARA only until tomorrow' } else { '' }) + ')' } else { '' }) })
    $ui.StQuar.Text     = "Quarantined files:  $($quar.Count)"
    $ui.StWaiting.Text  = 'Files waiting for a verdict:  ' + $(if ($st) { $st.waiting } else { 'unknown' })
    $ui.StToday.Text    = "Checked today:  $($todayRows.Count)   (quarantined: $(@($todayRows | Where-Object { $_.Result -like 'Quarantined*' }).Count))"
    $ui.TabQuar.Header  = "  Quarantine ($($quar.Count))  "
    $script:LastAct = $act
    Show-Activity $act
    # the 15 s refresh replaces the list: keep what you had selected (and the facts you're reading)
    $keep = @($ui.GridQuar.SelectedItems | ForEach-Object { $_.Id })
    $script:Reloading = $true
    try {
        $ui.GridQuar.ItemsSource = $quar
        foreach ($q in $quar) { if ($keep -contains $q.Id) { [void]$ui.GridQuar.SelectedItems.Add($q) } }
    } finally { $script:Reloading = $false }
    Update-QuarPane
    $ui.Footer.Text = "Updated $(Get-Date -Format 'HH:mm:ss')"
    return @{ running = $running; activity = $act.Count; quarantine = $quar.Count }
}

$ui.BtnRefresh.Add_Click({ $null = Update-View })
$ui.ChkRoutine.Add_Click({ Show-Activity $script:LastAct })
$ui.BtnLogs.Add_Click({ Start-Process explorer.exe -ArgumentList "`"$LogDir`"" })
$ui.BtnRestored.Add_Click({ if (Test-Path -LiteralPath $RestoreDir) { Start-Process explorer.exe -ArgumentList "`"$RestoreDir`"" } })
function Update-QuarPane {
    $n = $ui.GridQuar.SelectedItems.Count; $ui.BtnRestore.IsEnabled = ($n -gt 0); $ui.BtnDelete.IsEnabled = ($n -gt 0)
    $it = $ui.GridQuar.SelectedItem
    $t = if (-not $it) { 'Select a file to see its origin check.' }
        elseif (@($it.Facts).Count) { "$($it.Name): $($it.Origin)`n  - " + (@($it.Facts) -join "`n  - ") + "`nThis describes where the file came from. It is not proof the file is safe." }
        else { "$($it.Name): not checked yet - the watcher checks it within a minute." }
    if ($it -and $n -gt 1) { $t = "(showing the first of $n selected files)`n" + $t }
    if ($ui.QuarFacts.Text -cne $t) { $ui.QuarFacts.Text = $t }   # same text: leave it (keeps your highlight)
}
function Update-ActPane {
    $it = $ui.GridAct.SelectedItem
    $t = if ($it) { Get-ActDetails $it } else { 'Click an entry to see everything FileGate logged about it.' }
    if ($ui.ActFacts.Text -cne $t) { $ui.ActFacts.Text = $t }
    $ui.BtnActVt.IsEnabled = [bool]($it -and [string]$it.Raw.sha256 -match '\A[0-9a-fA-F]{64}\z')
}
$ui.GridQuar.Add_SelectionChanged({ if (-not $script:Reloading) { Update-QuarPane } })
$ui.GridAct.Add_SelectionChanged({ if (-not $script:Reloading) { Update-ActPane } })
$ui.BtnActVt.Add_Click({
    $sha = [string]$ui.GridAct.SelectedItem.Raw.sha256
    if ($sha -notmatch '\A[0-9a-fA-F]{64}\z') { return }   # validated hex only: never a crafted URL
    try { Start-Process "https://www.virustotal.com/gui/file/$($sha.ToLower())" -ErrorAction Stop }
    catch { [void][Windows.MessageBox]::Show("Could not open your browser: $($_.Exception.Message)", 'FileGate') }
})
$ui.BtnSelAll.Add_Click({ $ui.GridQuar.SelectAll(); $ui.GridQuar.Focus() | Out-Null })

function Get-SelectedQuar {
    # ids only ever go to the elevated script - each must be pure 16-hex (never a filename)
    $its = @($ui.GridQuar.SelectedItems)
    foreach ($it in $its) { if ([string]$it.Id -notmatch '^[0-9a-f]{16}$') { [Windows.MessageBox]::Show('Unexpected entry - refresh and try again.', 'FileGate') | Out-Null; return @() } }
    return $its
}

function Invoke-QuarAction($its, [string[]]$extra) {
    # one elevated run for all selected ids = one UAC prompt. Returns the exit code, or $null if cancelled.
    # ids ride on the command line (17 chars each): fine for hundreds of entries (limit ~32k chars)
    try {
        $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $p = Start-Process $ps -Verb RunAs -Wait -PassThru -WindowStyle Hidden `
            -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $Root 'Restore.ps1')`"", '-Id', ((@($its) | ForEach-Object { [string]$_.Id }) -join ',')) + $extra)
        return $p.ExitCode
    } catch { [Windows.MessageBox]::Show('Cancelled (admin permission was not given).', 'FileGate') | Out-Null; return $null }
}

function Get-NameList($its) {
    $names = @($its | Select-Object -First 8 | ForEach-Object { "  - $($_.Name)" })
    if (@($its).Count -gt 8) { $names += "  ... and $(@($its).Count - 8) more" }
    return ($names -join "`n")
}

$ui.BtnRestore.Add_Click({
    $its = @(Get-SelectedQuar); if ($its.Count -eq 0) { return }
    $q = if ($its.Count -eq 1) { "Release '$($its[0].Name)'?`n`nIt was quarantined because:`n$($its[0].Reason)" } else { "Release these $($its.Count) files?`n`n$(Get-NameList $its)" }
    $q += "`n`nOnly restore files you trust. Windows will ask for admin permission next."
    if ([Windows.MessageBox]::Show($q, 'FileGate - Restore', 'YesNo', 'Warning') -ne 'Yes') { return }
    $rc = Invoke-QuarAction $its @('-Yes')
    if ($rc -eq 0) {
        [Windows.MessageBox]::Show("Released to the Restored folder. Copy them wherever you want; FileGate won't quarantine them again.", 'FileGate') | Out-Null
        Start-Process explorer.exe -ArgumentList "`"$RestoreDir`""
    } elseif ($null -ne $rc) {
        [Windows.MessageBox]::Show("Some or all could not be restored (exit $rc). Anything not released is still listed. See the logs folder.", 'FileGate', 'OK', 'Error') | Out-Null
    }
    $null = Update-View
})

$ui.BtnDelete.Add_Click({
    $its = @(Get-SelectedQuar); if ($its.Count -eq 0) { return }
    $q = "PERMANENTLY delete $(if ($its.Count -eq 1) { 'this file' } else { "these $($its.Count) files" })?`n`n$(Get-NameList $its)`n`nThey are gone for good - this cannot be undone. Windows will ask for admin permission next."
    if ([Windows.MessageBox]::Show($q, 'FileGate - Delete permanently', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    $rc = Invoke-QuarAction $its @('-Delete', '-Yes')
    if ($null -ne $rc -and $rc -ne 0) {
        [Windows.MessageBox]::Show("Some or all could not be deleted (exit $rc). Anything left is still listed.", 'FileGate', 'OK', 'Error') | Out-Null
    }
    $null = Update-View
})

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(15)
$timer.Add_Tick({ $null = Update-View })

$r = Update-View
if ($NoShow) {
    $hidden = @($ui.GridAct.ItemsSource).Count
    $ui.ChkRoutine.IsChecked = $true; Show-Activity $script:LastAct
    $ui.GridAct.SelectedIndex = 0
    $ui.ActFacts.Select(0, 5)
    $null = Update-View   # refresh must keep the selection and your highlight
    "actHighlight=$($ui.ActFacts.SelectionLength)"
    "act=$($ui.GridAct.SelectedIndex) vtBtn=$($ui.BtnActVt.IsEnabled) actDetails=$($ui.ActFacts.Text -replace "`n", ' || ')"
    "running=$($r.running) activity=$($r.activity) quarantine=$($r.quarantine) banner=$($ui.BannerTitle.Text) shown=$hidden shownAll=$(@($ui.GridAct.ItemsSource).Count) today=$($ui.StToday.Text)"
    if (@($ui.GridQuar.ItemsSource).Count) { $ui.GridQuar.SelectedIndex = 0; "facts=$($ui.QuarFacts.Text)"; $ui.QuarFacts.Select(0, 5); $null = Update-View; "quarHighlight=$($ui.QuarFacts.SelectionLength)"; "kept=$($ui.GridQuar.SelectedItems.Count) factsAfter=$($ui.QuarFacts.Text.Split("`n")[0])" }; return
}
$timer.Start()
$null = $win.ShowDialog()
