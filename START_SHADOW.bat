@echo off
REM SHADOW - Standalone Native Security Assessment Platform
REM Startup Script - Starts backend and frontend on localhost (no ZAP or Java required)
setlocal
set "ROOT=%~dp0"

echo.
echo ============================================
echo   SHADOW - Native Security Assessment Platform
echo   Starting Services...
echo ============================================
echo.

REM Verify project virtual environment
if not exist "%ROOT%.venv\Scripts\python.exe" (
    echo ERROR: Python virtual environment not found at %ROOT%.venv\Scripts\python.exe
    echo Please run: %ROOT%.venv\Scripts\python.exe -m pip install -r %ROOT%backend\requirements.txt
    if not defined SHADOW_HEADLESS pause
    exit /b 1
)

REM Verify frontend dependencies
if not exist "%ROOT%frontend\node_modules" (
    echo WARNING: Frontend dependencies not installed.
    echo Run: cd /d %ROOT%frontend ^&^& npm.cmd install
    echo.
)

"%ROOT%.venv\Scripts\python.exe" "%ROOT%backend\scripts\database_ready.py" start
if errorlevel 1 exit /b 1

REM Prevent duplicate backend processes
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if %errorlevel%==0 (
    echo [OK] Backend is already listening on http://127.0.0.1:8000 - skipping duplicate start.
) else (
    echo Starting backend server on http://127.0.0.1:8000...
    start "SHADOW Backend" /D "%ROOT%backend" "%ROOT%.venv\Scripts\python.exe" "%ROOT%backend\main.py"
    echo Waiting for backend to start...
    powershell -NoProfile -Command "Start-Sleep -Seconds 5"
)

REM Verify backend responds
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 5; if ($r.StatusCode -eq 200) { Write-Host '[OK] Backend is running on http://127.0.0.1:8000' } else { Write-Host ('[WARN] Backend returned HTTP ' + $r.StatusCode) } } catch { Write-Host '[WARN] Backend may not be ready yet.' }"

"%ROOT%.venv\Scripts\python.exe" "%ROOT%backend\scripts\database_ready.py" health
if errorlevel 1 exit /b 1

REM Prevent duplicate frontend processes
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if %errorlevel%==0 (
    echo [OK] Frontend is already listening on http://127.0.0.1:5173 - skipping duplicate start.
) else (
    echo Starting frontend on http://127.0.0.1:5173...
    start "SHADOW Frontend" /D "%ROOT%frontend" node.exe "%ROOT%frontend\node_modules\vite\bin\vite.js" --host 127.0.0.1 --port 5173 --strictPort --bypass-lock
    echo Waiting for frontend to start...
    powershell -NoProfile -Command "Start-Sleep -Seconds 5"
)

REM Wait for the actual HTTP endpoint before opening the site.
powershell -NoProfile -Command "foreach ($i in 1..25) { try { if ((Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:5173/' -TimeoutSec 3).StatusCode -eq 200) { Write-Host '[OK] Frontend is running'; exit 0 } } catch {} Start-Sleep 1 }; Write-Host '[FAIL] Frontend did not start'; exit 1"
if errorlevel 1 exit /b 1

echo.
echo ============================================
echo   SHADOW is running on localhost.
echo   Backend:   http://127.0.0.1:8000
echo   Frontend:  http://127.0.0.1:5173
echo   API Docs:  http://127.0.0.1:8000/docs
echo ============================================
echo.
if not defined SHADOW_HEADLESS start "" "http://127.0.0.1:5173/"
echo Press any key to close this window (services will keep running).
if not defined SHADOW_HEADLESS pause >nul

