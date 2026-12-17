@echo off
@REM Copyright (c) 2026 Nyxarion. All rights reserved.
setlocal
cd /d "%~dp0"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Capture-Mobile.ps1" %*
    echo.
    pause
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Capture-Mobile.ps1" %*
)
endlocal
