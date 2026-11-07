#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('baseline','candidate')][string]$Label = 'baseline',
    [ValidateRange(30,86400)][int]$Seconds = 180,
    [ValidateRange(100,1000)][int]$IntervalMs = 200,
    [switch]$RequireIdleAtEnd,
    [string]$ReportRoot = $null
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = if ([string]::IsNullOrWhiteSpace($ReportRoot)) { Split-Path -Parent $PSScriptRoot } else { [IO.Path]::GetFullPath($ReportRoot) }
$directory = Join-Path $root 'reports\memory'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = Join-Path $directory "$Label-$stamp"
$csv = "$prefix.csv"
$report = "$prefix.txt"
$jsonPath = "$prefix.json"
$names = @('AISLiteNative','AISLiteWatchdog','KiroWfp','wfp_guard')
$perProcess = @{}
[long]$peakSampled = 0
[long]$peakHighWaterPair = 0
[long]$lastTotal = 0
$seenSession = $false
$samples = 0
$skippedMeasurements = 0

"timestamp,process,pid,working_set_bytes,process_peak_bytes" | Set-Content -LiteralPath $csv -Encoding UTF8
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        $list = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
        [long]$total = 0
        [long]$persistentHighWaterAtSample = 0
        foreach ($p in $list) {
            try {
                [long]$ws = $p.WorkingSet64
                [long]$hi = $p.PeakWorkingSet64
                $total += $ws
                if ($p.ProcessName -in @('AISLiteNative','AISLiteWatchdog')) {
                    $persistentHighWaterAtSample += $hi
                }
                $key = '{0}:{1}' -f $p.ProcessName, $p.Id
                if (-not $perProcess.ContainsKey($key)) {
                    $perProcess[$key] = @{ Name = $p.ProcessName; Pid = $p.Id; MaxWorkingSet = [long]0; MaxPeak = [long]0 }
                }
                $entry = $perProcess[$key]
                if ($ws -gt $entry.MaxWorkingSet) { $entry.MaxWorkingSet = $ws }
                if ($hi -gt $entry.MaxPeak) { $entry.MaxPeak = $hi }
                $now = (Get-Date).ToString('o')
                Add-Content -LiteralPath $csv -Encoding UTF8 -Value "$now,$($p.ProcessName),$($p.Id),$ws,$hi"
            } catch {
                # A short-lived process can exit between enumeration and inspection.
                $skippedMeasurements++
            }
        }
        if ($list.Count -gt 0) { $seenSession = $true }
        $lastTotal = $total
        if ($total -gt $peakSampled) { $peakSampled = $total }
        if ($persistentHighWaterAtSample -gt $peakHighWaterPair) {
            $peakHighWaterPair = $persistentHighWaterAtSample
        }
        $samples++
        Start-Sleep -Milliseconds $IntervalMs
    }
} finally {
    $timer.Stop()
}

# Upper bound is the maximum SUM OF CURRENTLY RUNNING manager/watchdog
# lifetime peaks at a sample, not a sum over sequentially replaced processes.
[long]$gateFigure = [Math]::Max($peakSampled, $peakHighWaterPair)
[long]$targetBytes = 20000000
$baselinePath = $null
$baselineBytes = $null
if ($Label -eq 'candidate') {
    $prior = Get-ChildItem -LiteralPath $directory -Filter 'baseline-*.json' -File |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($prior) {
        $baselinePath = $prior.FullName
        $baselineBytes = [long]((Get-Content -LiteralPath $prior.FullName -Raw | ConvertFrom-Json).gateFigureBytes)
    }
}

$idleProcesses = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
$clients = @(Get-Process -Name Claude,KiroCrew -ErrorAction SilentlyContinue)
$status = 'SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE'
if (-not $seenSession) {
    $status = 'INCONCLUSIVE_NO_LITE_PROCESS'
} elseif ($skippedMeasurements -gt 0) {
    $status = 'INCONCLUSIVE_MISSED_PROCESS_READS'
} elseif ($gateFigure -ge $targetBytes) {
    $status = 'OVER_LIMIT_OR_CONSERVATIVE_BOUND'
} elseif ($RequireIdleAtEnd -and $clients.Count -eq 0 -and $idleProcesses.Count -gt 0) {
    $status = 'FAILED_RESIDENT_AFTER_CLIENTS_EXIT'
} elseif ($RequireIdleAtEnd -and $clients.Count -gt 0) {
    $status = 'INCONCLUSIVE_CLIENTS_STILL_RUNNING'
} elseif ($Label -eq 'candidate' -and $null -eq $baselineBytes) {
    $status = 'INCONCLUSIVE_NO_BASELINE'
} elseif ($Label -eq 'candidate' -and $gateFigure -gt $baselineBytes) {
    $status = 'MEMORY_REGRESSION_VS_BASELINE'
}
$summary = [ordered]@{
    timestamp = (Get-Date).ToString('o')
    label = $Label
    durationSeconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
    sampleCount = $samples
    skippedProcessReads = $skippedMeasurements
    targetBytesExclusive = $targetBytes
    sampledCombinedPeakBytes = $peakSampled
    contemporaneousManagerWatchdogHighWaterBytes = $peakHighWaterPair
    gateFigureBytes = $gateFigure
    baselineFile = $baselinePath
    baselineGateFigureBytes = $baselineBytes
    deltaVsBaselineBytes = if ($null -ne $baselineBytes) { $gateFigure - $baselineBytes } else { $null }
    lastCombinedWorkingSetBytes = $lastTotal
    result = $status
    caveat = 'Read-only sampled monitoring, not ETW-based proof of all short-lived helpers or Windows networking acceptance.'
}
$summary | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
$lines = @(
    "Time: $($summary.timestamp)",
    "Label: $Label",
    "Observed duration: $($summary.durationSeconds) seconds",
    "Samples: $samples, unreadable/terminated process inspections: $skippedMeasurements",
    "Target (strict): less than $targetBytes bytes",
    "Simultaneous sampled peak: $peakSampled bytes",
    "Contemporaneous manager/watchdog high-water sum: $peakHighWaterPair bytes",
    "Conservative gate figure: $gateFigure bytes",
    "Baseline figure: $baselineBytes bytes",
    "Delta vs baseline: $($summary.deltaVsBaselineBytes) bytes (positive means more memory)",
    "Last sampled combined working set: $lastTotal bytes",
    "Result: $status",
    "NOTE: Real Claude/Kiro workloads, idle exit, and security acceptance need separate checks.",
    "Per-process maxima:"
)
foreach ($entry in ($perProcess.Values | Sort-Object Name, Pid)) {
    $lines += "  $($entry.Name) PID=$($entry.Pid) maxWS=$($entry.MaxWorkingSet) peakWS=$($entry.MaxPeak)"
}
$lines += "CSV: $csv"
$lines += "JSON: $jsonPath"
$lines | Set-Content -LiteralPath $report -Encoding UTF8
Get-Content -LiteralPath $report -Raw | Write-Host
if ($status -ne 'SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE') { exit 2 }
exit 0
