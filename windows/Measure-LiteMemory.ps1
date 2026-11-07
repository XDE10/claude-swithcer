#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('baseline','candidate')][string]$Label = 'baseline',
    [ValidateRange(30,86400)][int]$Seconds = 180,
    [ValidateRange(100,1000)][int]$IntervalMs = 200
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$directory = Join-Path $root 'reports\memory'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = Join-Path $directory "$Label-$stamp"
$csv = "$prefix.csv"
$report = "$prefix.txt"
$names = @('AISLiteNative','AISLiteWatchdog','KiroWfp','wfp_guard')
$observed = @{}
$peakSampled = [long]0
$peakUpperBound = [long]0
$seenSession = $false
$samples = 0
$lastTotal = [long]0

"timestamp,process,pid,working_set_bytes,process_peak_bytes" | Set-Content -LiteralPath $csv -Encoding UTF8
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        $list = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
        [long]$total = 0
        foreach ($p in $list) {
            try {
                [long]$ws = $p.WorkingSet64
                [long]$hi = $p.PeakWorkingSet64
                $total += $ws
                $key = "$($p.ProcessName):$($p.Id):$($p.StartTime.Ticks)"
                if (-not $observed.ContainsKey($key)) {
                    $observed[$key] = @{ Name = $p.ProcessName; Pid = $p.Id; MaxWorkingSet = [long]0; MaxPeak = [long]0 }
                }
                $entry = $observed[$key]
                if ($ws -gt $entry.MaxWorkingSet) { $entry.MaxWorkingSet = $ws }
                if ($hi -gt $entry.MaxPeak) { $entry.MaxPeak = $hi }
                $now = (Get-Date).ToString('o')
                Add-Content -LiteralPath $csv -Encoding UTF8 -Value "$now,$($p.ProcessName),$($p.Id),$ws,$hi"
            } catch {
                # A short-lived process may terminate between enumeration and inspection.
                # This means the result is a sampled bound, not exact ETW evidence.
            }
        }
        if ($list.Count -gt 0) { $seenSession = $true }
        $lastTotal = $total
        if ($total -gt $peakSampled) { $peakSampled = $total }
        $samples++
        Start-Sleep -Milliseconds $IntervalMs
    }
} finally {
    $timer.Stop()
}
# Conservative lifetime high-water upper bound: sum the maximum observed
# PeakWorkingSet64 of manager/watchdog PIDs, including replaced instances.
# Helpers are included in time samples but can escape short sampling windows.
[long]$persistentHighWater = 0
foreach ($entry in $observed.Values) {
    if ($entry.Name -in @('AISLiteNative','AISLiteWatchdog')) {
        $persistentHighWater += [long]$entry.MaxPeak
    }
}
$peakUpperBound = [Math]::Max($peakSampled, $persistentHighWater)
$targetBytes = [long]20000000
$status = if (-not $seenSession) { 'INCONCLUSIVE_NO_LITE_PROCESS' }
          elseif ($peakUpperBound -ge $targetBytes) { 'OVER_LIMIT_OR_CONSERVATIVE_BOUND' }
          else { 'SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE' }
$lines = @(
    "Time: $(Get-Date -Format o)"
    "Label: $Label"
    "Observed duration: $([Math]::Round($timer.Elapsed.TotalSeconds,2)) seconds"
    "Samples: $samples"
    "Target (strictly below): $targetBytes bytes"
    "Simultaneous sampled peak: $peakSampled bytes"
    "Manager/watchdog cumulative lifetime high-water upper bound: $persistentHighWater bytes"
    "Gate figure: $peakUpperBound bytes"
    "Last sampled combined working set: $lastTotal bytes"
    "Result: $status"
    "WARNING: An intermittent helper process may exit between samples."
    "WARNING: This is read-only telemetry, not a Windows leak/security acceptance."
    "Per-process maxima:"
)
foreach ($entry in ($observed.Values | Sort-Object Name, Pid)) {
    $lines += "  $($entry.Name) PID=$($entry.Pid) maxWS=$($entry.MaxWorkingSet) peakWS=$($entry.MaxPeak)"
}
$lines += "CSV: $csv"
$lines | Set-Content -LiteralPath $report -Encoding UTF8
Get-Content -LiteralPath $report -Raw | Write-Host
if ($status -eq 'OVER_LIMIT_OR_CONSERVATIVE_BOUND') { exit 2 }
if ($status -eq 'INCONCLUSIVE_NO_LITE_PROCESS') { exit 3 }
exit 0
