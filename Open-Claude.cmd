@echo off
"%SystemRoot%\System32\schtasks.exe" /Run /TN "\AISLite-Protected-Claude"
if errorlevel 1 pause
