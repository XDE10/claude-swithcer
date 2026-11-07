#Requires -Version 5.1
<#
AI_Switcher Lite: read-only WFP migration diagnosis.
Only invokes the bundled native helpers with "status" and "status-lock".
DOES NOT call lock/unlock/install/remove, change tasks, or change firewall rules.
Writes a local JSON diagnosis; safe to run while the old guard remains running.
#>
[CmdletBinding()]
param(
    [string] $LegacyRoot = 'D:\AI_Switcher'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Is-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-StatusOnly([string] $Exe, [string] $Command) {
    if ($Command -notin @('status', 'status-lock')) { throw 'Read-only commands only.' }
    $item = [ordered]@{ command = $Command; exitCode = $null; timedOut = $false; filters = $null; stdout = ''; stderr = ''; parseError = '' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Command
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        if (-not $p.Start()) { $item.parseError = 'Process failed to start'; return $item }
        if (-not $p.WaitForExit(8000)) {
            $item.timedOut = $true
            try { $p.Kill() } catch {}
            return $item
        }
        $item.exitCode = $p.ExitCode
        $out = $p.StandardOutput.ReadToEnd()
        $err = $p.StandardError.ReadToEnd()
        $item.stdout = if ($out.Length -gt 2048) { $out.Substring(0, 2048) } else { $out }
        $item.stderr = if ($err.Length -gt 2048) { $err.Substring(0, 2048) } else { $err }
        if ($p.ExitCode -eq 0) {
            try {
                $parsed = $out | ConvertFrom-Json -ErrorAction Stop
                if ($null -ne $parsed.filters) { $item.filters = [int]$parsed.filters }
                else { $item.parseError = 'JSON lacks filters field' }
            } catch { $item.parseError = 'JSON parse failed: ' + $_.Exception.Message }
        }
    } catch {
        $item.parseError = 'Native call failed: ' + $_.Exception.Message
    } finally { $p.Dispose() }
    return $item
}

$knownHashes = [ordered]@{
    'wfp_guard.exe' = '881d4854271fb4ecb5d306d5060bdf1acd9fb7358e61965df412913f7fab84c4'
    'KiroWfp.exe' = '10ce260fec316c54904dc8f4d38d7229bf6cb29a8c50976f0f874e27cd20a4aa'
}
$taskNames = @(
    'ClaudeNetworkGuard', 'ClaudeProcessExitEnforcer', 'ClaudeGuardFirewallRefresh',
    'ClaudeIPv6BindingWatchdog', 'KiroNetworkProtection', 'ClaudeBodyguard', 'ClaudeGuardTray'
)
$report = [ordered]@{
    kind = 'READ_ONLY_WFP_DIAGNOSTIC'
    utc = [DateTimeOffset]::UtcNow.ToString('o')
    admin = (Is-Administrator)
    legacyRootExists = (Test-Path -LiteralPath $LegacyRoot -PathType Container)
    helpers = @()
    tasks = @()
    notes = @('Filter counts are not proof of leak prevention.', 'No WFP mutations, scheduled-task changes, or application termination attempted.')
    canDeleteOld = $false
    readyToMigrate = $false
}

foreach ($name in $taskNames) {
    try {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($task) { $report.tasks += [ordered]@{ name = $name; enabled = [bool]$task.Settings.Enabled; state = [string]$task.State } }
    } catch { $report.tasks += [ordered]@{name=$name; queryError=$_.Exception.Message} }
}

foreach ($name in $knownHashes.Keys) {
    $path = Join-Path (Join-Path $LegacyRoot 'system') $name
    $entry = [ordered]@{ name = $name; present = (Test-Path -LiteralPath $path -PathType Leaf); hashMatchesKnown = $false; status = $null; statusLock = $null; error = '' }
    if ($entry.present) {
        try {
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $entry.hashMatchesKnown = ($hash -eq $knownHashes[$name])
            if ($entry.hashMatchesKnown) {
                $entry.status = Invoke-StatusOnly $path 'status'
                $entry.statusLock = Invoke-StatusOnly $path 'status-lock'
            } else { $entry.error = 'Hash mismatch; executable NOT invoked.' }
        } catch { $entry.error = $_.Exception.Message }
    }
    $report.helpers += $entry
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path (Join-Path $projectRoot 'reports') 'wfp'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outPath = Join-Path $outDir ('wfp-diagnostic-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
$report | ConvertTo-Json -Depth 12 | Out-File -FilePath $outPath -Encoding UTF8
Write-Host ('Read-only WFP diagnosis: ' + $outPath)
Write-Host ('Administrator: ' + $report.admin)
foreach ($h in $report.helpers) {
    $a = if ($null -ne $h.status) { 'status=' + $h.status.exitCode + ' filters=' + $h.status.filters } else { 'status unavailable' }
    $b = if ($null -ne $h.statusLock) { 'status-lock=' + $h.statusLock.exitCode + ' filters=' + $h.statusLock.filters } else { 'status-lock unavailable' }
    Write-Host ($h.name + ': ' + $a + '; ' + $b)
}
Write-Host 'No task stopped. No WFP rules modified. Do not delete the old installation yet.'
