@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "TARGET=%~1"
set "VENV=%~dp0\.venv\Scripts\python.exe"
set "BENCH=%~dp0bench\run.py"

if not exist "%VENV%" (
    echo [ERROR] Virtual environment not found
    pause
    exit /b 1
)

if "%TARGET%"=="" (
    echo =========================================
    echo   VULNFORGE — Lab Benchmark
    echo =========================================
    echo.

    netstat -an | findstr ":9900.*LISTENING" >nul 2>&1
    if errorlevel 1 (
        echo [INFO] Starting lab server on port 9900...
        start "" "%VENV%" lab\app_lab.py
        timeout /t 3 /nobreak >nul
    ) else (
        echo [INFO] Lab server already running
    )

    set "TARGET=http://127.0.0.1:9900"
)

echo [INFO] Target : %TARGET%
echo.

"%VENV%" "%BENCH%"

echo.
echo Done. Results in runs/ directory.
pause
