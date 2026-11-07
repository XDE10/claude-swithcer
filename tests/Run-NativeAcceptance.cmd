@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Run-NativeAcceptance.ps1"
set "AIS_LITE_RESULT=%ERRORLEVEL%"
pause
exit /b %AIS_LITE_RESULT%
