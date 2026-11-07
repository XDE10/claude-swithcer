#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Get-ScheduledTaskActionText {
    param([Parameter(Mandatory=$true)][object]$Action)
    $parts = @()
    foreach ($propertyName in @('Execute','Arguments')) {
        # Task Scheduler actions are polymorphic. ComHandler actions do not
        # expose Execute/Arguments; inspect PSObject properties before reading.
        $property = $Action.PSObject.Properties[$propertyName]
        if ($null -ne $property -and $null -ne $property.Value) {
            $value = [string]$property.Value
            if (-not [string]::IsNullOrWhiteSpace($value)) { $parts += $value }
        }
    }
    return ($parts -join ' ')
}


$root = Split-Path -Parent $PSScriptRoot
$hostScript = Join-Path $PSScriptRoot 'Lite-Hidden-TaskHost.vbs'
$nativeExe = Join-Path $root 'bin\AISLiteNative.exe'
$reportDir = Join-Path $root 'reports\verification'
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null

$results = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    verifierProcessId = $PID
    hostScriptExists = Test-Path -LiteralPath $hostScript -PathType Leaf
    nativeExecutableExists = Test-Path -LiteralPath $nativeExe -PathType Leaf
    hostScriptTargetsNative = $false
    tasks = @()
    projectScopedLegacyManagers = @()
    pass = $false
}
if ($results.hostScriptExists) {
    $hostText = [IO.File]::ReadAllText($hostScript)
    $reconcilePath = Join-Path $PSScriptRoot 'Auto-Reconcile.ps1'
    if (Test-Path -LiteralPath $reconcilePath -PathType Leaf) {
        $reconcileText = [IO.File]::ReadAllText($reconcilePath)
        $results.hostScriptTargetsNative = $hostText.Contains('Auto-Reconcile.ps1') -and
            $reconcileText.Contains('bin\AISLiteNative.exe') -and
            $reconcileText.Contains('Start-Process -FilePath $nativeExe')
    }
}
foreach ($client in @('Claude','Kiro')) {
    $name = "AISLite-Protected-$client"
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    $entry = [ordered]@{ name = $name; exists = [bool]$task; enabled = $false; actionMatches = $false; principal = $null; logonType = $null; runLevel = $null }
    if ($task) {
        $entry.enabled = ([string]$task.State -ne 'Disabled')
        $entry.principal = [string]$task.Principal.UserId
        $entry.logonType = [string]$task.Principal.LogonType
        $entry.runLevel = [string]$task.Principal.RunLevel
        $entry.actionMatches = [bool](@($task.Actions | Where-Object {
            $actionText = Get-ScheduledTaskActionText -Action $_
            $actionText -match 'Lite-Hidden-TaskHost\.vbs' -and
                $actionText -match [regex]::Escape($client)
        }).Count -gt 0)
    }
    $results.tasks += $entry
}
try {
    $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        # Do not report this verifier's own PowerShell host as a resident manager.
        $_.ProcessId -ne $PID -and
        $_.ExecutablePath -match '\\(python|powershell|pwsh)\.exe$' -and
        $_.CommandLine -and $_.CommandLine.Contains($root)
    } | Select-Object ProcessId,Name,ExecutablePath)
    $results.projectScopedLegacyManagers = $processes
} catch {
    $results.projectScopedLegacyManagers = @(@{ inventoryError = $_.Exception.Message })
}
$results.pass = $results.hostScriptExists -and $results.nativeExecutableExists -and
    $results.hostScriptTargetsNative -and
    (@($results.tasks | Where-Object { -not ($_.exists -and $_.enabled -and $_.actionMatches) }).Count -eq 0) -and
    (@($results.projectScopedLegacyManagers).Count -eq 0)

$path = Join-Path $reportDir ('native-task-verification-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
[IO.File]::WriteAllText($path,($results | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$results | ConvertTo-Json -Depth 8
Write-Host "Report: $path"
if (-not $results.pass) { exit 1 }
