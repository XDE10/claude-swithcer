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
$buildDir = Join-Path $bin ([Guid]::NewGuid().ToString('N'))
try {
    $gxx = Get-Command g++.exe -ErrorAction Stop
    $gcc = Join-Path (Split-Path -Parent $gxx.Source) 'gcc.exe'
    if (-not (Test-Path -LiteralPath $gcc -PathType Leaf)) {
        throw 'gcc.exe is required next to g++.exe (MinGW-w64).'
    }

    New-Item -ItemType Directory -Path $buildDir | Out-Null
    $watchdogOut = Join-Path $buildDir 'AISLiteWatchdog.exe'
    $managerOut = Join-Path $buildDir 'AISLiteNative.exe'
    $wfpOut = Join-Path $bin 'wfp_guard.exe'
    $pinPath = Join-Path $bin 'wfp_guard.sha256'
    $artifacts = @($managerOut, $watchdogOut)
    if ($BuildWfpGuard -or -not (Test-Path -LiteralPath $pinPath -PathType Leaf)) {
        $wfpOut = Join-Path $buildDir 'wfp_guard.exe'
        & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s `
            (Join-Path $root 'native\wfp_guard.cpp') `
            -o $wfpOut -lfwpuclnt -lole32 -luuid
        if ($LASTEXITCODE -ne 0) { throw 'wfp_guard build failed.' }
        $pin = (Get-FileHash -LiteralPath $wfpOut -Algorithm SHA256).Hash.ToLowerInvariant()
        $pinPath = Join-Path $buildDir 'wfp_guard.sha256'
        Set-Content -LiteralPath $pinPath -Value $pin -Encoding Ascii
        $artifacts += @($wfpOut, $pinPath)
    } else {
        $pin = (Get-Content -LiteralPath $pinPath -Raw).Trim()
        if ($pin -cnotmatch '\A[0-9a-f]{64}\z' -or
            $pin -ne (Get-FileHash -LiteralPath $wfpOut -Algorithm SHA256).Hash) {
            throw 'WFP helper does not match its build pin. Rebuild with -BuildWfpGuard.'
        }
    }
    $pinHeader = Join-Path $buildDir 'wfp_helper_pin.hpp'
    Set-Content -LiteralPath $pinHeader -Value ('#define AIS_WFP_HELPER_SHA256 "' + $pin + '"') -Encoding Ascii

    & $gcc -Os -Wall -Wextra -nostdlib -fno-stack-protector -s `
        '-Wl,-e,watchdogEntry' '-Wl,--subsystem,windows' `
        (Join-Path $root 'native\watchdog.c') `
        -o $watchdogOut -lkernel32 -lgcc
    if ($LASTEXITCODE -ne 0) { throw 'Native watchdog build failed.' }

    & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s -DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00 `
        -I $buildDir `
        -ffunction-sections -fdata-sections '-Wl,--gc-sections' `
        (Join-Path $root 'native\session.cpp') `
        -o $managerOut -lwinhttp -lws2_32 -liphlpapi -lbcrypt -ltaskschd -lole32 -loleaut32 -luuid -lpsapi -ladvapi32 -luserenv -luser32 -lshell32
    if ($LASTEXITCODE -ne 0) { throw 'Native session manager build failed.' }

    $wfpProbeSource = Join-Path $root 'tests\native_wfp_probe.cpp'
    if (Test-Path -LiteralPath $wfpProbeSource -PathType Leaf) {
        $wfpProbeOut = Join-Path $root 'tests\AISLiteWfpRegression.exe'
        & $gxx.Source -std=c++20 -Os -Wall -Wextra -static -municode -s -DWINVER=0x0A00 -D_WIN32_WINNT=0x0A00 `
            -I $buildDir `
            $wfpProbeSource -o $wfpProbeOut -lfwpuclnt -lws2_32 -lole32 -luuid
        if ($LASTEXITCODE -ne 0) { throw 'WFP regression probe build failed.' }
    }

    $suffix = if ($Install) { '' } else { '.next' }
    $published = foreach ($artifact in $artifacts) {
        $name = [IO.Path]::GetFileNameWithoutExtension($artifact) + $suffix + [IO.Path]::GetExtension($artifact)
        $destination = Join-Path $bin $name
        Move-Item -LiteralPath $artifact -Destination $destination -Force
        $destination
    }
    if (Test-Path -LiteralPath $wfpProbeSource -PathType Leaf) {
        $published += $wfpProbeOut
    }
    foreach ($artifact in $published) {
        $item = Get-Item -LiteralPath $artifact
        $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
        [pscustomobject]@{ Name = $item.Name; Bytes = $item.Length; SHA256 = $hash }
    }
    if ($RunAudit) {
        & (Join-Path $bin "AISLiteNative$suffix.exe") --audit
        if ($LASTEXITCODE -ne 0) { throw 'Native preflight audit failed.' }
    }
    if (-not $Install) {
        Write-Host 'Staged .next build artifacts. Pass -Install to publish them to the checkout bin directory.'
    }
} finally {
    Get-ChildItem -LiteralPath $buildDir -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $buildDir -ErrorAction SilentlyContinue
    Stop-Transcript | Out-Null
    Write-Host "Build log: $logPath"
    Get-Content -LiteralPath $logPath -Raw | Write-Host
}
