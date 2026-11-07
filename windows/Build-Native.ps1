#Requires -Version 5.1
[CmdletBinding()]
param([switch]$RunAudit)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'bin'
$reportDir = Join-Path $root 'reports\native-build'
New-Item -ItemType Directory -Path $bin,$reportDir -Force | Out-Null
$logPath = Join-Path $reportDir ('native-build-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
Start-Transcript -Path $logPath -Force | Out-Null
try {
$gxx = Get-Command g++.exe -ErrorAction Stop
$gcc = Join-Path (Split-Path -Parent $gxx.Source) 'gcc.exe'
if (-not (Test-Path -LiteralPath $gcc -PathType Leaf)) {
    throw 'gcc.exe is required next to g++.exe (MinGW-w64).'
}

$watchdogOut = Join-Path $bin 'AISLiteWatchdog.next.exe'
$managerOut = Join-Path $bin 'AISLiteNative.next.exe'

& $gcc -Os -Wall -Wextra -nostdlib -fno-stack-protector -s `
    '-Wl,-e,watchdogEntry' '-Wl,--subsystem,windows' `
    (Join-Path $PSScriptRoot '..\native\watchdog.c') `
    -o $watchdogOut -lkernel32 -lgcc
if ($LASTEXITCODE -ne 0) { throw 'Native watchdog build failed.' }

& $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s `
    -ffunction-sections -fdata-sections '-Wl,--gc-sections' `
    (Join-Path $PSScriptRoot '..\native\session.cpp') `
    -o $managerOut -lwinhttp -lws2_32 -liphlpapi -lbcrypt -ltaskschd -lole32 -loleaut32 -luuid -lpsapi
if ($LASTEXITCODE -ne 0) { throw 'Native session manager build failed.' }

$wfpProbeOut = Join-Path $root 'tests\AISLiteWfpRegression.exe'
$wfpProbeSource = Join-Path $root 'tests\native_wfp_probe.cpp'
foreach ($required in @(
    (Join-Path $root 'native\json.hpp'),
    (Join-Path $bin 'wfp_guard.exe'),
    (Join-Path $bin 'KiroWfp.exe'),
    $wfpProbeSource
)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw ("Required native source or existing WFP helper missing: " + $required)
    }
}
& $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s `
    $wfpProbeSource -o $wfpProbeOut -lfwpuclnt -lws2_32 -lole32 -luuid
if ($LASTEXITCODE -ne 0) { throw 'WFP regression probe build failed.' }

$artifacts = @($managerOut, $watchdogOut, $wfpProbeOut)
foreach ($artifact in $artifacts) {
    $item = Get-Item -LiteralPath $artifact
    $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    [pscustomobject]@{ Name = $item.Name; Bytes = $item.Length; SHA256 = $hash }
}
if ($RunAudit) {
    & $managerOut --audit
    if ($LASTEXITCODE -ne 0) { throw 'Native preflight audit failed.' }
}
Write-Host 'Staged binaries only. No installation, WFP mutation, or version replacement was performed.'
} finally {
    Stop-Transcript | Out-Null
    Write-Host "Build log: $logPath"
    Get-Content -LiteralPath $logPath -Raw | Write-Host
}
