@echo off
rem FileGate installer: double-click. Asks for admin permission, then runs Setup.ps1 from this folder.
rem The path travels in an env var, so spaces/apostrophes in the folder name cannot break the quoting.
set "FG_SETUP=%~dp0src\Setup.ps1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -NoExit -File ' + [char]34 + $env:FG_SETUP + [char]34)"
