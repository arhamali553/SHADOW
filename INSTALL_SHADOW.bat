@echo off
REM SHADOW - Portable Client Installation Script (Windows PowerShell 5.1 compatible)
REM Uses relative paths (%~dp0) so it works in any directory, including paths with spaces.
setlocal

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"

echo.
echo ============================================
echo   SHADOW - Client Installation
echo   Directory: %ROOT_DIR%
echo ============================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [FAIL] Python was not found in PATH. Install Python 3.12+ and re-run.
    if not defined SHADOW_HEADLESS pause
    exit /b 1
)

where node >nul 2>&1
if errorlevel 1 (
    echo [FAIL] Node.js was not found in PATH. Install Node.js 18+ and re-run.
    if not defined SHADOW_HEADLESS pause
    exit /b 1
)

if not exist "%ROOT_DIR%\.venv\Scripts\python.exe" (
    echo Creating Python virtual environment...
    python -m venv "%ROOT_DIR%\.venv"
    if errorlevel 1 (
        echo [FAIL] Could not create virtual environment.
        if not defined SHADOW_HEADLESS pause
        exit /b 1
    )
)

echo Installing backend Python dependencies...
"%ROOT_DIR%\.venv\Scripts\python.exe" -m pip install -r "%ROOT_DIR%\backend\requirements.txt"
if errorlevel 1 (
    echo [FAIL] Backend dependency installation failed.
    if not defined SHADOW_HEADLESS pause
    exit /b 1
)

if not exist "%ROOT_DIR%\frontend\node_modules" (
    echo Installing frontend dependencies...
    pushd "%ROOT_DIR%\frontend"
    call npm.cmd install
    if errorlevel 1 (
        popd
        echo [FAIL] Frontend dependency installation failed.
        if not defined SHADOW_HEADLESS pause
        exit /b 1
    )
    popd
) else (
    echo [OK] Frontend node_modules already present.
)

if not exist "%ROOT_DIR%\.env" (
    if exist "%ROOT_DIR%\.env.example" (
        echo [INFO] No .env found. Copy .env.example to .env and configure MONGODB_URI and JWT_SECRET_KEY.
    )
)

echo.
echo [OK] SHADOW installation checks complete.
echo Next step: configure .env if needed, then run START_SHADOW.bat
if not defined SHADOW_HEADLESS pause
