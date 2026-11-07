@echo off
setlocal
set "AIS_LITE_PROBE=%~dp0AISLiteWfpRegression.exe"
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $id=[Security.Principal.WindowsIdentity]::GetCurrent(); if(-not ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run this file as administrator.'}; if(-not (Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort 17891,5476 -ErrorAction SilentlyContinue | Group-Object -Property LocalPort | Measure-Object | Where-Object Count -EQ 2)){throw 'Open the protected Claude and Kiro entries and wait for the Kiro dashboard first.'}; $ip=Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.PrefixOrigin -eq 'Dhcp' -and $_.IPAddress -match '^(192.168.|10.|172.(1[6-9]|2d|3[01]).)'} | Select-Object -First 1; if(-not $ip){throw 'No suitable private IPv4 test endpoint.'}; & $env:AIS_LITE_PROBE $ip.IPAddress; $code=$LASTEXITCODE; Get-Content -LiteralPath (Join-Path (Split-Path (Split-Path $env:AIS_LITE_PROBE)) 'reports\native-wfp-regression.log'); exit $code"
set "AIS_LITE_TEST_RESULT=%ERRORLEVEL%"
pause
exit /b %AIS_LITE_TEST_RESULT%
