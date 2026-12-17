@echo off
@REM Copyright (c) 2026 Nyxarion. All rights reserved.
setlocal
cd /d "%~dp0"
python "%~dp0capture.py" %*
if "%~1"=="" pause
endlocal
