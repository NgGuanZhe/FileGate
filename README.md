# FileGate

A whole-computer gate for new risky files on Windows. When any executable-type file is
created anywhere on the machine — Downloads, Desktop, a USB stick, a quiet drop in
ProgramData — FileGate checks it automatically:

1. **YARA locally** (free, instant, private) against the [YARA Forge](https://github.com/YARAHQ/yara-forge)
   community rule packs — known malware families get quarantined immediately.
2. **VirusTotal cloud** (hash lookup; uploading unknown executables is opt-in) — if 3+
   engines flag it *and* they mostly call it actual malware (Trojan/Stealer/Backdoor...),
   it gets quarantined. If 2+ engines name a stealer, ransomware, backdoor, RAT or spyware
   it is quarantined **even when most engines call it a HackTool** (a crack with a bundled
   stealer) — restore it if you trust it.

**Quarantined** = moved to `Quarantine\`, locked to Administrators-only, renamed so it
can't be double-clicked, toast notification shown. Every quarantined file keeps a sidecar
`.json` (original path, hash, reason). Getting it back is one click in the **FileGate app**
(Quarantine tab → Restore) — nothing is ever pasted from a log into a shell.

Cracked-software policy: detections that are mostly *HackTool/PUP-class* (KMS activators,
keygens) are **logged, not quarantined** — AV vendors flag those even when they're
harmless, and the classification names tell them apart from actual malware.

A few community YARA rules are treated the same way **for validly signed files only**
(`yara_soft_rules` in `config.json`: logged, and VirusTotal decides when the file is in VT scope;
signed files in app folders are YARA-only, so the hit is just logged) because they were shown to fire
on clean, signed software. An unsigned file matching them is quarantined as usual: `CAPE_Risepro` matches
a standard C++ string routine (20 clean files on a test PC — Samsung DeX, Sogou Pinyin) and
`CAPE_Bumblebeeshellcode_1` matches `setPath` plus the LZMA decoder every installer carries
(Overwolf's installer). Remove a name to make it quarantine again; add one if a rule keeps hitting
something you trust. Older installs pick up the default automatically; an explicit `[]` is kept.

Layered on top of, not instead of: **keep your real-time antivirus on.** FileGate is the
second gate, not the first.

## How it works

```
Sysmon driver (Microsoft, kernel-level)
   └─ logs ONLY: file-create events (11) for risky extensions, everywhere including USB,
      mark-of-the-web writes (15) that catch browser downloads, and new PE files (29,
      exe/dll by content, any extension - catches DLL sideloads and temp-name downloads).
      ~zero CPU: filtering happens in the kernel.
Watcher.ps1 (PowerShell, starts at logon, ~3 s poll)
   ├─ tails the Sysmon event log (catches up after sleep/restart - 64 MB buffer)
   ├─ waits until no program is still writing the file (2-hour torrents are safe),
   │  and follows download-manager renames (setup.exe.!qB -> setup.exe); a file that keeps
   │  changing with no writer is checked after 10 min anyway
   ├─ YARA scan  → malware-family hit?  → QUARANTINE
   ├─ VT lookup  → 3+ engines + malware-class names? → QUARANTINE
   │              mostly HackTool/PUP names? → log only
   ├─ unknown executable → uploaded to VT → verdict later → maybe QUARANTINE
   └─ writes Logs\status.json every 30 s for the FileGate app
FileGate app (Start menu, runs as you, read-only)
   └─ Status / Activity / Quarantine tabs; Restore asks Windows for admin permission
```

- Whole-computer coverage, all filesystems (Event 11) **plus** browser downloads, which
  arrive as temp-then-rename (Event 15 fires on the final path with the mark-of-the-web).
- Process attribution: the log records which program created every file.
- VirusTotal free-tier respected (4 requests/min, 450/day cap). YARA checks **every** gated
  file; VT quota is spent on what matters:

  | File | YARA | VirusTotal |
  |---|---|---|
  | Anything downloaded (mark-of-the-web) | ✓ | ✓ |
  | Executable / DLL anywhere else — signed or not (Downloads, Desktop, Temp, USB, torrents) | ✓ | ✓ |
  | Script outside dev/app-update folders (Startup, Temp, Desktop, ProgramData, USB...) | ✓ | ✓ |
  | Script inside `node_modules`, `site-packages`, VS Code extensions, app-update folders, or `Program Files` (admin-only; an Acrobat update drops ~800 `.js`) | ✓ | — |
  | Validly signed executable, not downloaded, in `C:\Windows`, `C:\Program Files*` or `AppData` app folders (Windows/app updates, installers) — except Temp, the user-writable `C:\Windows` spots, Startup folders, browser cache and anything under a `Downloads`/`Desktop` folder | ✓ | — |

  A known-malware hash seen again (second copy, re-extracted zip) is quarantined instantly
  with no VT lookup. A YARA malware-rule match quarantines straight away — unless the file is
  validly signed: then VT gets a second opinion, and only a definite VT clean lets it through
  (logged and shown as a pop-up; re-checked after 7 days). Unknown to VT, no key or no quota →
  quarantined as usual. When VT is offline or the quota is spent, files wait in a retry queue.

  **VT queue by risk.** Files waiting for a lookup are taken in risk order, and the daily cap is
  split so one big install can't starve your downloads:

  | Priority | Which files | Daily lookups | If they run out |
  |---|---|---|---|
  | 0 | YARA HackTool/crack hit (VT decides if a stealer rides along) | all 450 | wait for tomorrow |
  | 1 | Downloaded, or in Downloads/Desktop/Temp/Startup/browser cache, USB or network drive; unsigned program elsewhere | all 450 | wait for tomorrow |
  | 2 | The same risky places, but part of a burst (>20 files from one program in 10 min, e.g. a zip unpacked in Downloads) | all 450 | wait for tomorrow |
  | 3 | Low-risk: scripts and signed programs in ordinary folders, bursts of programs there (game/SDK installs) | 450 − `vt_reserve_high` (150) = 300 | YARA's verdict alone, logged |

  Risky files are never skipped: a burst only moves them back in the line. Identical copies in the
  queue (one helper file written to 25 folders) share one lookup. The app shows the split
  ("150 kept for downloads and risky files").
  No key = YARA-only mode (still useful).
- Privacy: YARA is fully local. VirusTotal lookups send only the file's hash. **Uploading** unknown
  executables is **off by default** — Setup asks (VirusTotal shares uploaded files with security
  vendors and premium users); change `upload_enabled` in `config.json` later. Scripts, `.reg` and
  `.lnk` files are never uploaded. Clean/unknown verdicts are re-checked after 1–7 days; malware
  verdicts are kept.

## Install (any Windows 10/11 laptop, Home or Pro)

Prerequisites: admin rights, internet, a [VirusTotal API key](https://www.virustotal.com/gui/my-apikey)
(optional — YARA-only mode works without).

```powershell
git clone https://github.com/<you>/FileGate.git C:\Tools\FileGate   # any folder works
```

Then double-click **`Install.cmd`** in that folder (Windows asks for admin permission) — or run
`.\src\Setup.ps1` from an elevated PowerShell. Setup asks for your VirusTotal key (Enter = skip),
whether to upload unknown executables (default No), and whether to exclude the Quarantine folder
from Defender. It finishes by planting a harmless test file and **waiting to confirm it was
quarantined** (`SELF-TEST PASSED`). If Sysmon is already installed by another tool, Setup asks
before replacing its config, and Uninstall leaves it installed.

The clone is just the **source** — put it anywhere; after install you can move or delete it. Setup installs the program to
`C:\Program Files\FileGate` — a location Windows already protects, so unelevated malware
cannot rewrite, rename or replace the watcher that runs elevated. To update FileGate later:
`git pull` in the clone, check `git status` shows no local changes you didn't make, then double-click
`Install.cmd` again.

That is the whole install. Setup downloads everything else at install time (Sysmon with
our config, official YARA binaries, the weekly YARA Forge core pack), compiles the rule
packs, registers a logon scheduled task, adds a **FileGate** Start menu entry and a
**Settings → Apps** entry, and drops a harmless self-test file to prove the pipeline
end-to-end. Nothing binary is committed to the repo.

### What's in the repo

```
FileGate/
├─ Install.cmd               double-click installer (asks for admin, runs src\Setup.ps1)
├─ README.md
├─ src/
│  ├─ Setup.ps1              installs/updates to C:\Program Files\FileGate; -UpdateRules refreshes YARA rules
│  ├─ Watcher.ps1            the background gate (starts at logon, elevated)
│  ├─ FileGate-UI.ps1        the FileGate app window
│  ├─ Restore.ps1            releases a quarantined file (the app's Restore button)
│  ├─ Toggle.ps1             the "FileGate On-Off" Start menu switch
│  └─ Uninstall.ps1          removes everything (Settings -> Apps -> Uninstall)
├─ config/
│  ├─ config.example.json    default settings (copied to config.json at install)
│  └─ sysmon-filegate.xml    Sysmon rules: which file events get logged
└─ rules/
   └─ local-test.yar         the self-test YARA rule
```

Setup installs these **flat** into `C:\Program Files\FileGate` (plus `bin\`, `Logs\`, `Quarantine\`,
`Restored\`), so the installed paths in this README don't include `src\` or `config\`.

Re-running Setup is safe (idempotent); it never overwrites your `config.json`.

## Step 0 — if you're replacing another antivirus

FileGate assumes **Microsoft Defender real-time protection is ON**. While a third-party
antivirus (e.g. Kaspersky) is installed, Defender sits passive and the FileGate app shows an
orange warning banner. When you switch:

1. Uninstall the other antivirus normally, then run its removal tool if it has one (Kaspersky:
   [`kavremover`](https://support.kaspersky.com/uni-install)) — leftover drivers can keep Defender passive.
2. Windows Security → Virus & threat protection → confirm real-time protection is on.
3. `Get-MpComputerStatus | Select RealTimeProtectionEnabled` → should print `True`.

## Daily use

Open **FileGate** from the Start menu:

- **Status** — green *You are protected* only when the watcher is alive and reporting, Defender
  real-time protection is confirmed on, Sysmon is running and YARA rules are loaded; orange names
  whichever is missing (or *looks stuck*); red *not running*.
- **Activity** — every file checked and the result (Clean, Quarantined, Logged, Unknown to VirusTotal...). Click an entry to see everything logged about it — full path, the program that created it, why, YARA/VT details, SHA-256 (selectable to copy) — and **Look up on VirusTotal** to open its VT page in your browser (only the hash is sent).
- **Quarantine** — what was caught and why. Select one or several (Ctrl/Shift-click, or **Select all**) → **Restore selected...** or **Delete selected permanently...** — one admin prompt for the lot. Deleted files are gone for good; their malware verdict stays remembered, so a fresh copy is still quarantined.
  **Origin check** (column + details under the list): who signed the file, which program created it and who signed *that*, whether both name the same publisher (exact organisation + country from the certificates — no lists, no web lookups, no fuzzy matching), whether it was downloaded, and where it was. "Matches a normal *X* update" only when every one of those checks holds; anything it can't check it says so. It describes where a file came from, not that it's safe — a vendor's own hijacked updater (3CX, 2023) would pass it.

The app only reads; closing it doesn't stop protection (the watcher runs in the background).

A **shield icon** in the notification area (the ^ hidden-icons flyout by the clock) shows the same
status at a glance — green ✓, orange !, red ✕ (not running) or red ⏸ (you turned it off) — with a pop-up if protection drops. Double-click opens
the app; right-click → open, turn on/off, or hide it until next sign-in. Drag it onto the taskbar to
keep it always visible.

| Question | Answer |
|---|---|
| How do I check a file manually? | You don't need to — new files are checked automatically. For old files, [vt-cli](https://github.com/VirusTotal/vt-cli) or the VT website; for whole-machine sweeps, Malwarebytes Free's on-demand scan. |
| Something got quarantined. Now what? | Start menu → **FileGate** → Quarantine tab → select it → **Restore selected...** (Windows asks for admin permission). Or, from an elevated PowerShell: `& "$env:ProgramFiles\FileGate\Restore.ps1"` — it lists quarantined files with the reason; pick a number. The file is unlocked into `C:\Program Files\FileGate\Restored\`; then, from a **normal** window or File Explorer, copy it wherever you want (the script prints where it came from). Its hash is allowlisted, so FileGate won't quarantine your copy again. Restore only releases FileGate's hold: if **Defender** also detects the file, it deletes it from `Restored\` straight away — allow it in Windows Security → Protection history only if you truly trust it. The admin step never writes outside the FileGate folder, so a junction planted in a user folder can't redirect it. |
| False positive on a crack? | Mostly-HackTool verdicts stay on disk (logged only). If something you trust was quarantined, restore it from the app — its hash is then allowlisted. |
| Keeping rules current | Monthly, elevated: `& "$env:ProgramFiles\FileGate\Setup.ps1" -UpdateRules` (re-downloads the YARA Forge core pack + recompiles). Use the installed copy, not the clone: anything on your account can edit `C:\Tools\FileGate`. |
| Did anything happen today? | The app's **Activity** tab. Raw log: `$env:ProgramFiles\FileGate\Logs\filegate-<today>.jsonl` — one JSON line per decision (no admin needed to read), kept 90 days. Decision lines carry `verdict`, `path`, `sha256`, `image` (the program that created the file), YARA/VT details, and `createdUtc` + `secondsToVerdict` (file creation → decision) — ready for metrics or a SIEM (Wazuh/Elastic). |
| Updating FileGate | `git pull` in the clone, then double-click `Install.cmd` again (your `config.json` is kept). |
| Turning it off for a while | Start menu → **FileGate On-Off** (asks for admin). Off stays off across restarts until you click it again; the app shows red meanwhile. Sysmon keeps recording, so when you turn it back on, files created while it was off are checked. To skip a folder permanently, use `exclude_paths` instead. |

## Excluding folders (VMs, dev projects)

FileGate checks every new executable/script, so folders that churn out builds or hold VM disks and
lab tools can be skipped. In an **admin** Notepad, edit `C:\Program Files\FileGate\config.json`:

```json
"exclude_paths": ["C:\\VMs\\", "D:\\Projects\\"],
```

- Backslashes are **doubled** inside JSON. Use whole folders: a drive root (`C:\`) or a whole user
  folder (`C:\Users\you\`) is refused, and the watcher won't start (red banner) until it's fixed.
- Sign out and back in (or restart) to apply. The log records the active list at startup.
- An excluded folder is a **blind spot**: anything placed there is never checked. Keep the list
  short, and never exclude Downloads, Desktop or Temp.
- This is FileGate only. Defender has its own list (Windows Security → Virus & threat protection →
  Manage settings → Exclusions) - keep that one even narrower.

## Uninstall

**Settings → Apps → FileGate → Uninstall** (removes Sysmon, the task, the Defender exclusion, the
Start menu entry and `C:\Program Files\FileGate`). The manual equivalent:

```powershell
& "$env:ProgramFiles\FileGate\bin\Sysmon64.exe" -u force   # removes the Sysmon driver+service
Unregister-ScheduledTask -TaskName FileGate -Confirm:$false
Remove-MpPreference -ExclusionPath "$env:ProgramFiles\FileGate\Quarantine"
Remove-Item "$env:ProgramFiles\FileGate" -Recurse -Force    # program, logs, quarantine
# the C:\Tools\FileGate clone is just source - delete it whenever you like
```

## Testing it safely (no real malware needed)

| Test | Expected | How |
|---|---|---|
| Self-test | Quarantined (YARA path) + toast, then removed from quarantine by Setup | Automatic at the end of Setup |
| EICAR test file | Quarantined (VirusTotal path, ~60 engines) | Create it by hand: paste the EICAR string from eicar.org into Notepad, save as `eicar.com`. Your antivirus will grab it first unless the folder is excluded there — FileGate still sees it. |
| AMTSO PUA test file | **Logged, not quarantined** (crack/HackTool policy) | amtso.org → Security Features Check → potentially unwanted application |
| Restore | File appears in `Restored\`, not re-quarantined when copied | FileGate app → Quarantine → Restore selected... |

For real samples, use **Windows Sandbox** (disposable VM, Windows Pro) — never your main system.

## Platform

Built on Windows 11 Pro with Windows PowerShell 5.1; the decision logic is covered by an
automated test suite (kept out of this repo). Windows 10 is supported via an archived
Microsoft-signed Sysmon build (auto-selected by Setup). Windows Home works — nothing here
needs Pro.

## Roadmap (phase 2 — honeypot)

Infostealer tripwires: plant bait files (fake Discord tokens, wallet dirs, browser
credential stores in decoy locations) with audit ACLs. A legitimate program has no reason
to read them; anything that does fires Security Event 4663 with the offending process
name → kill the process, firewall-block its executable, toast. Inspiration: the
removed "A Better Antivirus" project — same concept, rebuilt on native Windows
mechanisms. Planned after the core gate has run stable.

## Known limits

- FileGate acts **after** a file is written and settled — a program can already be running by then.
  Defender (or another real-time antivirus) is the blocking layer.
- VirusTotal allows 4 lookups a minute (free tier). Every new file is YARA-scanned as soon as it settles (a YARA hit is quarantined immediately); files that also need VT wait in a queue that takes one lookup whenever the rate allows, so a burst (hundreds of files from one update) delays only their VT verdicts, not other files' checks.
- The watcher runs while the installing account is signed in; Sysmon keeps logging meanwhile and the
  watcher catches up from the 64 MB event log at next sign-in.
- Logs, `status.json` and `Restored\` are readable by all local users (paths and file names of what
  was checked). Fine on a personal PC; on a shared PC, treat them as visible to other users.
- The file is write-locked while it is hashed and YARA-scanned (its folders can't be renamed either),
  so the verdict matches the bytes. If YARA fails on a file, a VirusTotal result for it isn't cached
  as final — the next time the file shows up, YARA runs again.
- Quarantine is re-checked at every watcher start: each quarantined file is re-locked admin-only and
  a lost record is recreated.
  Between the scan and the move it is free again; a swap there is caught by the post-move hash and
  the file stays quarantined, flagged.
- Rule updates download the latest YARA Forge core pack (not pinned, so updates keep working).
- If Sysmon was already installed, Setup offers **K = keep mine** once you have merged
  `config/sysmon-filegate.xml` into your config; the self-test then confirms the events arrive.

## Security notes for reviewers

- The watcher runs elevated, so it runs from `C:\Program Files\FileGate`: Administrators +
  SYSTEM full control, Users read-only, owned by Administrators. Unelevated code cannot
  rewrite the scripts, stage payloads, or rename the folder (or its parent) away.
  `config.json` (VT key), `Quarantine\` and `.private\` (VT upload temp files) are
  Administrators + SYSTEM only.
- `Quarantine\` is excluded from Defender (so our verdicts stay inspectable and restores
  are possible). Quarantined files have ownership moved to Administrators so the
  downloading user cannot re-grant access from unelevated code. The quarantine move refuses
  paths that pass through a junction/symlink (OneDrive's cloud-file folders are allowed — they
  don't redirect) and re-hashes the moved file; a file swapped after detection stays in
  quarantine, flagged, and is never moved back by the elevated watcher. If you'd rather
  Defender delete quarantined files, remove the exclusion.
- The elevated scripts reset `PSModulePath` to the Windows/Program Files module folders before
  doing anything (PowerShell otherwise loads modules from your Documents folder first, so a planted
  module would run as admin), and call `icacls`/`powershell` by full path. VT uploads use a private
  copy that must hash-match the judged file, so a folder swapped for a junction can't make the
  watcher publish an admin-only file. The YARA download is pinned to its published SHA-256.
  `curl` is called with `-q` so a user-writable `_curlrc` can't alter the elevated upload.
- The FileGate app runs unelevated and only reads `Logs\` (the watcher writes `status.json`
  there because users can't list `Quarantine\`). Its Restore button starts `Restore.ps1`
  through the Windows admin prompt and passes only a 16-hex-character id, never a filename.
- Quarantine is *move + strip inheritance + admins-only* — not encryption. An
  administrator can restore anything (via `Restore.ps1`); that's the point.
- Sysmon runs as a boot-start kernel driver — standard Microsoft Sysinternals
  component, unsigned-config changes require admin. Uninstall anytime with
  `Sysmon64 -u force`.
- Everything FileGate does is visible in the JSONL logs, and `config.json` is
  never committed (`.gitignore`).
