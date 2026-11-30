#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$BuildWfpGuard,
    [switch]$RunAudit
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'bin'
$reportDir = Join-Path $root 'reports\native-build'
New-Item -ItemType Directory -Path $bin, $reportDir -Force | Out-Null
$logPath = Join-Path $reportDir ('native-build-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
Start-Transcript -Path $logPath -Force | Out-Null
try {
    $gxx = Get-Command g++.exe -ErrorAction Stop
    $gcc = Join-Path (Split-Path -Parent $gxx.Source) 'gcc.exe'
    if (-not (Test-Path -LiteralPath $gcc -PathType Leaf)) {
        throw 'gcc.exe is required next to g++.exe (MinGW-w64).'
    }

    $suffix = if ($Install) { '' } else { '.next' }
    $watchdogOut = Join-Path $bin ("AISLiteWatchdog$suffix.exe")
    $managerOut = Join-Path $bin ("AISLiteNative$suffix.exe")

    & $gcc -Os -Wall -Wextra -nostdlib -fno-stack-protector -s `
        '-Wl,-e,watchdogEntry' '-Wl,--subsystem,windows' `
        (Join-Path $root 'native\watchdog.c') `
        -o $watchdogOut -lkernel32 -lgcc
    if ($LASTEXITCODE -ne 0) { throw 'Native watchdog build failed.' }

    & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s -DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00 `
        -ffunction-sections -fdata-sections '-Wl,--gc-sections' `
        (Join-Path $root 'native\session.cpp') `
        -o $managerOut -lwinhttp -lws2_32 -liphlpapi -lbcrypt -ltaskschd -lole32 -loleaut32 -luuid -lpsapi -ladvapi32 -luserenv -luser32 -lshell32
    if ($LASTEXITCODE -ne 0) { throw 'Native session manager build failed.' }

    $artifacts = @($managerOut, $watchdogOut)

    if ($BuildWfpGuard) {
        $wfpOut = Join-Path $bin ("wfp_guard$suffix.exe")
        & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s `
            (Join-Path $root 'native\wfp_guard.cpp') `
            -o $wfpOut -lfwpuclnt -lole32 -luuid
        if ($LASTEXITCODE -ne 0) { throw 'wfp_guard build failed.' }
        $artifacts += $wfpOut
        Write-Host 'NOTE: If you rebuilt wfp_guard, update its pinned SHA-256 in native/guard.hpp, windows/Auto-Reconcile.ps1, and windows/Wfp-Control.ps1 before rebuilding AISLiteNative.' -ForegroundColor Yellow
    }

    $wfpProbeSource = Join-Path $root 'tests\native_wfp_probe.cpp'
    if (Test-Path -LiteralPath $wfpProbeSource -PathType Leaf) {
        $wfpProbeOut = Join-Path $root 'tests\AISLiteWfpRegression.exe'
        & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s -DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00 `
            $wfpProbeSource -o $wfpProbeOut -lfwpuclnt -lws2_32 -lole32 -luuid
        if ($LASTEXITCODE -ne 0) { throw 'WFP regression probe build failed.' }
        $artifacts += $wfpProbeOut
    }

    foreach ($artifact in $artifacts) {
        $item = Get-Item -LiteralPath $artifact
        $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
        [pscustomobject]@{ Name = $item.Name; Bytes = $item.Length; SHA256 = $hash }
    }
    if ($RunAudit) {
        & $managerOut --audit
        if ($LASTEXITCODE -ne 0) { throw 'Native preflight audit failed.' }
    }
    if (-not $Install) {
        Write-Host 'Staged *.next.exe binaries only. Pass -Install (when Claude is closed) to write production EXEs.'
    }
} finally {
    Stop-Transcript | Out-Null
    Write-Host "Build log: $logPath"
    Get-Content -LiteralPath $logPath -Raw | Write-Host
}
