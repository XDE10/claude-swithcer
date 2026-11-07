$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run Run-NativeAcceptance.cmd as administrator.'
}

$root = Split-Path -Parent $PSScriptRoot
$current = Join-Path $root 'bin\AISLiteNative.exe'
$candidate = Join-Path $root 'bin\AISLiteNative.next.exe'
$watchdog = Join-Path $root 'bin\AISLiteWatchdog.exe'
$candidateWatchdog = Join-Path $root 'bin\AISLiteWatchdog.next.exe'
$report = Join-Path $root 'reports\native-acceptance.log'
$sessionLog = Join-Path $root 'logs\native-lite.log'
$lockTools = @(
    @{ Exe = Join-Path $root 'bin\wfp_guard.exe'; Manifest = Join-Path $root 'private\claude-manifest.txt' },
    @{ Exe = Join-Path $root 'bin\KiroWfp.exe'; Manifest = Join-Path $root 'private\kiro-manifest.txt' }
)

function Write-Result([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    Add-Content -LiteralPath $report -Encoding UTF8 -Value $line
    Write-Host $line
}

function Wait-Until([int]$Seconds, [scriptblock]$Condition) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds 200
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    return $false
}

function Get-LiteProcesses {
    Get-Process AISLiteNative,AISLiteWatchdog,KiroWfp,wfp_guard -ErrorAction SilentlyContinue
}

function Measure-Lite {
    $processes = @(Get-LiteProcesses)
    $sample = ($processes | Measure-Object WorkingSet64 -Sum).Sum
    $script:peak = [Math]::Max($script:peak, [long]$sample)
    # PeakWorkingSet64 is process-lifetime high-water data, not just the
    # 200 ms sampler. Sum manager/watchdog peaks conservatively.
    $longLived = @($processes | Where-Object ProcessName -in @('AISLiteNative','AISLiteWatchdog'))
    $highWater = ($longLived | Measure-Object PeakWorkingSet64 -Sum).Sum
    $script:lifetimePeak = [Math]::Max($script:lifetimePeak, [long]$highWater)
}

function Assert-Locks {
    foreach ($scope in $lockTools) {
        $expected = 2 * @(Get-Content -LiteralPath $scope.Manifest | Where-Object { $_ -match '^[ps]\t' }).Count
        $raw = & $scope.Exe status-lock
        if ($LASTEXITCODE -ne 0 -or ($raw | ConvertFrom-Json).filters -ne $expected) {
            throw ('Persistent lock could not be verified for ' + (Split-Path -Leaf $scope.Exe))
        }
    }
}

function Start-Protected([string]$Client) {
    & schtasks.exe /Run /TN "\AISLite-Protected-$Client" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not start $Client" }
}

if (-not (Test-Path -LiteralPath $candidate) -or
    -not (Test-Path -LiteralPath $candidateWatchdog) -or
    -not (Test-Path -LiteralPath $watchdog)) {
    throw 'The staged native manager/watchdog build or current rollback binary is missing.'
}
$baselineFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'reports\memory') -Filter 'baseline-*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
if ($baselineFiles.Count -eq 0) {
    throw 'A measured old-version baseline is required. Run windows\OneClick-Prepare.ps1 with both Claude and Kiro open first.'
}
$baselineData = Get-Content -LiteralPath $baselineFiles[0].FullName -Raw | ConvertFrom-Json
if ($baselineData.result -notin @('SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE','OVER_LIMIT_OR_CONSERVATIVE_BOUND') -or
    $null -eq $baselineData.gateFigureBytes -or [long]$baselineData.gateFigureBytes -le 0) {
    throw "The saved old-version baseline is inconclusive ($($baselineData.result))."
}
$baselineBytes = [long]$baselineData.gateFigureBytes
if (Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue) {
    Write-Host 'Save your work, exit Claude and Kiro, then press Enter. This test opens fresh windows and deliberately closes them.'
    [void](Read-Host)
}
if (-not (Wait-Until 60 { -not (Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue) })) {
    throw 'A previous application or Lite session is still running.'
}

Assert-Locks
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backup = Join-Path $root ('bin\AISLiteNative.before-acceptance-' + $stamp + '.exe')
$watchdogBackup = Join-Path $root ('bin\AISLiteWatchdog.before-acceptance-' + $stamp + '.exe')
Copy-Item -LiteralPath $current -Destination $backup
Copy-Item -LiteralPath $watchdog -Destination $watchdogBackup
Set-Content -LiteralPath $report -Encoding UTF8 -Value 'AI Switcher Lite native acceptance'
$script:peak = 0
$script:lifetimePeak = 0
# The DNS/DoH/external IPv6 release gate is not yet implemented or verified.
# For safety this is a reversible pre-acceptance test, not a production promotion.
$releaseApproved = $false
$passed = $false
Write-Result ("Prior manager SHA256: " + (Get-FileHash -LiteralPath $current -Algorithm SHA256).Hash)
Write-Result ("Candidate manager SHA256: " + (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash)
Write-Result ("Prior watchdog SHA256: " + (Get-FileHash -LiteralPath $watchdog -Algorithm SHA256).Hash)
Write-Result ("Candidate watchdog SHA256: " + (Get-FileHash -LiteralPath $candidateWatchdog -Algorithm SHA256).Hash)
try {
    Copy-Item -LiteralPath $candidateWatchdog -Destination $watchdog -Force
    Copy-Item -LiteralPath $candidate -Destination $current -Force
    Start-Protected Claude
    if (-not (Wait-Until 45 {
        Measure-Lite
        Get-Process Claude -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -NE 0
    })) { throw 'Claude did not open.' }
    Write-Result 'Claude window opened.'
    Start-Protected Kiro
    if (-not (Wait-Until 155 {
        Measure-Lite
        $gateway = netstat.exe -ano | Select-String ':5476\s+.*LISTENING'
        $window = Get-Process KiroCrew -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -NE 0
        return [bool]($gateway -and $window)
    })) { throw 'Kiro application window and gateway did not both open.' }
    Write-Result 'Kiro application window and gateway opened.'
    Write-Host 'For the next 60 seconds, use Claude and Kiro normally. The candidate memory sample will run for the full minute.'
    [void](Wait-Until 60 {
        Measure-Lite
        if (-not (Get-Process AISLiteNative -ErrorAction SilentlyContinue) -or
            -not (Get-Process AISLiteWatchdog -ErrorAction SilentlyContinue)) {
            throw 'Session or independent watchdog stopped during memory sampling.'
        }
        return $false
    })
    Write-Result "Combined sampled working-set peak: $script:peak bytes."
    Write-Result "Combined manager/watchdog lifetime high-water sum: $script:lifetimePeak bytes."

    $ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.PrefixOrigin -eq 'Dhcp' -and $_.IPAddress -match '^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)'
    } | Select-Object -First 1
    if (-not $ip) { throw 'No suitable private IPv4 test endpoint.' }
    & (Join-Path $PSScriptRoot 'AISLiteWfpRegression.exe') $ip.IPAddress
    if ($LASTEXITCODE -ne 0) { throw 'Isolated WFP regression failed.' }
    Write-Result 'All 17 isolated WFP checks passed.'

    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class AISLiteFaultTest {
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
}
'@
    $manager = Get-Process AISLiteNative -ErrorAction Stop
    $logLines = @(Get-Content -LiteralPath $sessionLog).Count
    if ([AISLiteFaultTest]::NtSuspendProcess($manager.Handle) -ne 0) {
        throw 'Could not suspend the Lite test process.'
    }
    Write-Result 'Suspended the entire Lite test process.'
    if (-not (Wait-Until 45 {
        -not (Get-Process -Id $manager.Id -ErrorAction SilentlyContinue) -and
        -not (Get-Process Claude,KiroCrew,AISLiteWatchdog -ErrorAction SilentlyContinue)
    })) { throw 'The independent watchdog did not clean up in time.' }
    Assert-Locks
    $newLog = @(Get-Content -LiteralPath $sessionLog | Select-Object -Skip $logLines)
    if (-not ($newLog -match 'External watchdog reapplied both WFP locks')) {
        throw 'The watchdog did not report a successful lock.'
    }
    Write-Result 'External watchdog relocked WFP and terminated both protected apps.'
    $measuredPeak = [Math]::Max($script:peak, $script:lifetimePeak)
    Write-Result "Acceptance memory figure (max sampled sum / manager+watchdog high-water sum): $measuredPeak bytes."
    if ($measuredPeak -ge 20000000) { throw 'The combined measured peak was not below 20,000,000 bytes.' }
    Write-Result "Previous installed-version baseline: $baselineBytes bytes."
    Write-Result "Candidate minus baseline: $($measuredPeak - $baselineBytes) bytes."
    if ($measuredPeak -gt $baselineBytes) {
        throw "Memory regression: candidate $measuredPeak bytes exceeds previous version $baselineBytes bytes."
    }
    $passed = $true
    Write-Result ("Installed manager SHA256: " + (Get-FileHash -LiteralPath $current -Algorithm SHA256).Hash)
    Write-Result ("Installed watchdog SHA256: " + (Get-FileHash -LiteralPath $watchdog -Algorithm SHA256).Hash)
    Write-Result 'PREACCEPTANCE_PASS: native session, isolated WFP, watchdog and measured memory. DNS/DoH/external IPv6 remain unverified; original binaries will be restored.'
} catch {
    Write-Result ('FAIL: ' + $_.Exception.Message)
} finally {
    if (-not $releaseApproved) {
        $active = Get-Process AISLiteNative -ErrorAction SilentlyContinue
        if ($active) {
            # This script owns the fresh acceptance-test session.
            $active | Stop-Process -Force
        }
        if (-not (Wait-Until 45 { -not (Get-Process AISLiteNative,AISLiteWatchdog -ErrorAction SilentlyContinue) })) {
            throw 'Rollback deferred because a Lite test process is still running.'
        }
        Assert-Locks
        Copy-Item -LiteralPath $watchdogBackup -Destination $watchdog -Force
        Copy-Item -LiteralPath $backup -Destination $current -Force
        Write-Result 'Restored both prior native binaries after verifying both WFP locks. No production promotion performed.'
    }
}
if (-not $passed) { exit 1 }
Write-Host 'Pre-acceptance passed and previous binaries restored. Production promotion remains blocked pending DNS/IPv6 evidence.'
