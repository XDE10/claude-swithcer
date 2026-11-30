#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Protected-Runtime.ps1')
$root = Get-ProtectedRuntimeRoot
Assert-ProtectedRuntimeTree $root -Root
$hostScript = Join-Path $root 'windows\Lite-Hidden-TaskHost.vbs'
$wscript = Join-Path ([Environment]::SystemDirectory) 'wscript.exe'
$accountSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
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
    $reconcilePath = Join-Path $root 'windows\Auto-Reconcile.ps1'
    if (Test-Path -LiteralPath $reconcilePath -PathType Leaf) {
        $reconcileText = [IO.File]::ReadAllText($reconcilePath)
        $results.hostScriptTargetsNative = $hostText.Contains('Auto-Reconcile.ps1') -and
            $reconcileText.Contains('bin\AISLiteNative.exe') -and
            $reconcileText.Contains('Start-Process -FilePath $nativeExe')
    }
}
foreach ($client in @('Claude')) {
    $name = "AISLite-Protected-$client"
    $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    $entry = [ordered]@{ name = $name; exists = [bool]$task; enabled = $false; actionMatches = $false; principalMatches = $false; principal = $null; logonType = $null; runLevel = $null }
    if ($task) {
        $entry.enabled = ([string]$task.State -ne 'Disabled')
        $entry.principal = [string]$task.Principal.UserId
        $entry.logonType = [string]$task.Principal.LogonType
        $entry.runLevel = [string]$task.Principal.RunLevel
        $actions = @($task.Actions)
        $expectedArguments = '//B //Nologo "' + $hostScript + '" ' + $client
        if ($actions.Count -eq 1) {
            $action = $actions[0]
            $entry.actionMatches = $null -ne $action.PSObject.Properties['Execute'] -and
                $action.Execute -eq $wscript -and $action.Arguments -eq $expectedArguments -and
                $action.WorkingDirectory -eq $root
        }
        $entry.principalMatches = $entry.logonType -eq 'Interactive' -and $entry.runLevel -eq 'Highest'
        if ($entry.principalMatches) {
            try {
                $taskSid = [Security.Principal.SecurityIdentifier]::new($entry.principal)
            } catch {
                $taskSid = [Security.Principal.NTAccount]::new($entry.principal).Translate([Security.Principal.SecurityIdentifier])
            }
            $entry.principalMatches = $taskSid.Value -eq $accountSid
        }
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
    (@($results.tasks | Where-Object { -not ($_.exists -and $_.enabled -and $_.actionMatches -and $_.principalMatches) }).Count -eq 0) -and
    (@($results.projectScopedLegacyManagers).Count -eq 0)

$path = Join-Path $reportDir ('native-task-verification-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
[IO.File]::WriteAllText($path,($results | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$results | ConvertTo-Json -Depth 8
Write-Host "Report: $path"
if (-not $results.pass) { exit 1 }
