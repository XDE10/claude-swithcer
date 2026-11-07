#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$hostScript = Join-Path $PSScriptRoot 'Lite-Hidden-TaskHost.vbs'
$nativeExe = Join-Path $root 'bin\AISLiteNative.exe'
$reportDir = Join-Path $root 'reports\verification'
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null

$results = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    hostScriptExists = Test-Path -LiteralPath $hostScript -PathType Leaf
    nativeExecutableExists = Test-Path -LiteralPath $nativeExe -PathType Leaf
    hostScriptTargetsNative = $false
    tasks = @()
    projectScopedLegacyManagers = @()
    pass = $false
}
if ($results.hostScriptExists) {
    $hostText = [IO.File]::ReadAllText($hostScript)
    $results.hostScriptTargetsNative = $hostText.Contains('bin\AISLiteNative.exe')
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
            $_.Arguments -match 'Lite-Hidden-TaskHost\.vbs' -and
            $_.Arguments -match [regex]::Escape($client)
        }).Count -gt 0)
    }
    $results.tasks += $entry
}
try {
    $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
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
