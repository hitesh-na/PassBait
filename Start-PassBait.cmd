@echo off
setlocal
title PassBait - Windows decoy monitor
cd /d "%SystemRoot%\System32"
where.exe py.exe >nul 2>&1
if errorlevel 1 (
    python.exe -I "%~dp0passbait.py"
) else (
    py.exe -I "%~dp0passbait.py"
)
if errorlevel 1 (
    echo.
    echo See START-HERE.txt. Use a Python 3.11 or newer installation you trust.
    echo For live monitoring, right-click Start-PassBait.cmd and select Run as administrator.
    pause
)
endlocal
