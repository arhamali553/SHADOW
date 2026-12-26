@echo off
REM SHADOW - Standalone Native Security Assessment Platform
REM Health Check Script - Checks backend, frontend, database, native engine, and OpenAPI (no ZAP/Java)
setlocal
set "ROOT=%~dp0"

echo.
echo ============================================
echo   SHADOW - Health Check
echo ============================================
echo.

echo [1/6] Checking Virtual Environment (%ROOT%.venv)...
if exist "%ROOT%.venv\Scripts\python.exe" (
    echo       [OK] Found %ROOT%.venv\Scripts\python.exe
) else (
    echo       [FAIL] Missing %ROOT%.venv\Scripts\python.exe
)

echo [2/6] Checking Backend (http://127.0.0.1:8000/health)...
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 5; if ($r.StatusCode -eq 200) { Write-Host '      [OK] Backend is running' } else { Write-Host ('      [FAIL] Backend HTTP ' + $r.StatusCode) } } catch { Write-Host '      [FAIL] Backend not responding' }"

echo [3/6] Checking Frontend (http://127.0.0.1:5173)...
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:5173/' -TimeoutSec 5; if ($r.StatusCode -eq 200) { Write-Host '      [OK] Frontend is running' } else { Write-Host ('      [FAIL] Frontend HTTP ' + $r.StatusCode) } } catch { Write-Host '      [FAIL] Frontend not responding' }"

echo [4/6] Checking selected MongoDB mode...
"%ROOT%.venv\Scripts\python.exe" "%ROOT%backend\scripts\database_ready.py" health
if errorlevel 1 exit /b 1

echo [5/6] Checking Native Analysis Engine (/native/status)...
powershell -NoProfile -Command "try { $n = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/native/status' -TimeoutSec 5; if ($n.status -eq 'ready') { Write-Host '      [OK] Native passive analysis engine is ready (no ZAP/Java required)' } else { Write-Host '      [WARN] Unexpected native status' } } catch { Write-Host '      [SKIP] Backend not running or /native/status unavailable' }"

echo [6/6] Checking OpenAPI for obsolete /zap routes...
powershell -NoProfile -Command "try { $o = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/openapi.json' -TimeoutSec 5; $zapPaths = $o.paths.PSObject.Properties.Name | Where-Object { $_ -like '/zap*' }; if ($zapPaths) { Write-Host ('      [FAIL] Obsolete routes found: ' + ($zapPaths -join ', ')) } else { Write-Host '      [OK] Zero /zap routes in OpenAPI' } } catch { Write-Host '      [SKIP] Backend not running' }"

echo.
echo ============================================
echo   Health check complete.
echo ============================================
echo.
if not defined SHADOW_HEADLESS pause
