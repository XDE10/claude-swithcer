@echo off
"%SystemRoot%\System32\schtasks.exe" /Run /TN "\AISLite-Protected-Kiro"
if errorlevel 1 pause
