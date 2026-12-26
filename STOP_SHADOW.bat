@echo off
setlocal
echo Stopping only this SHADOW instance. Atlas data is unaffected.
set "SHADOW_ROOT=%~dp0"
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $root=$env:SHADOW_ROOT; foreach ($proc in Get-CimInstance Win32_Process) { if (!$proc.CommandLine) {continue}; $cmd=$proc.CommandLine.Replace('/','\'); if (($proc.Name -eq 'python.exe' -and $cmd.Contains($root+'backend\main.py')) -or ($proc.Name -eq 'node.exe' -and $cmd.Contains($root+'frontend\node_modules\') -and $cmd.Contains('vite') -and $cmd.Contains('--port 5173 --strictPort'))) { Write-Host 'Stopping SHADOW' $proc.ProcessId; Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue } }"
if errorlevel 1 exit /b 1
if not defined SHADOW_HEADLESS pause
