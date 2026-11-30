#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$sourceRoot = Split-Path -Parent $PSScriptRoot
$runtimeRoot = Join-Path $env:ProgramFiles 'AISLite'
$hostScript = Join-Path $runtimeRoot 'windows\Lite-Hidden-TaskHost.vbs'
$reconcilePath = Join-Path $runtimeRoot 'windows\Auto-Reconcile.ps1'
$nativeExe = Join-Path $runtimeRoot 'bin\AISLiteNative.exe'
$reportDir = Join-Path $sourceRoot 'reports\verification'
$administratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$ownerRightsSid = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
$taskIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$taskUserSid = $taskIdentity.User.Value
$unprivilegedSids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
[void]$unprivilegedSids.Add('S-1-1-0')
[void]$unprivilegedSids.Add('S-1-5-11')
[void]$unprivilegedSids.Add('S-1-5-32-545')
[void]$unprivilegedSids.Add($taskUserSid)
foreach ($group in $taskIdentity.Groups) {
    $sid = $group.Value
    if ($sid -ne $administratorsSid.Value -and $sid -ne $systemSid.Value -and
        -not $sid.StartsWith('S-1-16-', [StringComparison]::OrdinalIgnoreCase)) {
        [void]$unprivilegedSids.Add($sid)
    }
}
$runtimeWriteMask = [int64]([Security.AccessControl.FileSystemRights]::WriteData -bor
    [Security.AccessControl.FileSystemRights]::AppendData -bor
    [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership)
$replacePathMask = [int64]([Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership)
$deleteChildMask = [int64][Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles

function Assert-AclDoesNotGrant([string]$Path, [int64]$RightsMask) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse point in protected path: $($item.FullName)"
    }
    $acl = Get-Acl -LiteralPath $item.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($unprivilegedSids.Contains($owner)) { throw "Unprivileged path owner: $($item.FullName)" }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $unprivilegedSids.Contains($rule.IdentityReference.Value) -and
            (([int64]$rule.FileSystemRights -band $RightsMask) -ne 0)) {
            throw "Unprivileged path replacement permission: $($item.FullName)"
        }
    }
}

function Assert-ProtectedAncestorChain {
    $components = [Collections.Generic.List[string]]::new()
    $cursor = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($env:ProgramFiles))
    while ($null -ne $cursor) {
        $components.Insert(0, $cursor.FullName)
        $cursor = $cursor.Parent
    }
    for ($index = 0; $index -lt $components.Count; $index++) {
        $mask = if ($index -eq ($components.Count - 1)) { $runtimeWriteMask } else { $replacePathMask }
        Assert-AclDoesNotGrant $components[$index] $mask
        if ($index -gt 0) { Assert-AclDoesNotGrant $components[$index - 1] $deleteChildMask }
    }
}

function Assert-ProtectedRuntime {
    Assert-ProtectedAncestorChain
    $required = @(
        $hostScript,
        $reconcilePath,
        $nativeExe,
        (Join-Path $runtimeRoot 'bin\AISLiteWatchdog.exe'),
        (Join-Path $runtimeRoot 'bin\wfp_guard.exe'),
        (Join-Path $runtimeRoot 'private\config.json'),
        (Join-Path $runtimeRoot 'private\claude-manifest.txt')
    )
    foreach ($path in $required) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing protected runtime file: $path" }
    }
    $rootItem = Get-Item -LiteralPath $runtimeRoot -Force -ErrorAction Stop
    $items = @($rootItem) + @(Get-ChildItem -LiteralPath $runtimeRoot -Force -Recurse)
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point in protected runtime: $($item.FullName)"
        }
        $acl = Get-Acl -LiteralPath $item.FullName
        $hasOwnerRights = $false
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = $rule.IdentityReference.Value
            if ($sid -eq $ownerRightsSid.Value) { $hasOwnerRights = $true }
            if ($sid -ne $administratorsSid.Value -and $sid -ne $systemSid.Value -and
                (([int64]$rule.FileSystemRights -band $runtimeWriteMask) -ne 0)) {
                throw "Runtime item grants non-administrator write access: $($item.FullName)"
            }
        }
        if (-not $hasOwnerRights) { throw "Runtime item does not constrain owner rights: $($item.FullName)" }
    }
    $owner = (Get-Acl -LiteralPath $runtimeRoot).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $administratorsSid.Value) { throw 'Protected runtime is not administrator-owned.' }
}

function Assert-ProtectedTaskSecurity([string]$ExpectedUserSid) {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $registered = $scheduler.GetFolder('\').GetTask('\AISLite-Protected-Claude')
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($registered.GetSecurityDescriptor(7))
    if ($descriptor.Owner.Value -ne $administratorsSid.Value -or
        ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) {
        throw 'Scheduled task owner or DACL protection is unsafe.'
    }
    $taskWriteMask = [int64]0x500D0016
    $taskExecuteMask = [int64]0x20000020
    $principalCanRun = $false
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or
            $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed) { continue }
        $sid = $ace.SecurityIdentifier.Value
        $mask = [int64]$ace.AccessMask -band [int64]0xffffffff
        if ($sid -ne $administratorsSid.Value -and $sid -ne $systemSid.Value -and
            (($mask -band $taskWriteMask) -ne 0)) {
            throw "Scheduled task grants modification rights to $sid."
        }
        if ($sid -eq $ExpectedUserSid -and (($mask -band $taskExecuteMask) -ne 0)) {
            $principalCanRun = $true
        }
    }
    if (-not $principalCanRun) { throw 'Scheduled task user lacks read/execute access.' }
}

function Resolve-AccountSid([string]$Account) {
    if ($Account.StartsWith('S-1-', [StringComparison]::OrdinalIgnoreCase)) { return $Account }
    return ([Security.Principal.NTAccount]::new($Account)).Translate(
        [Security.Principal.SecurityIdentifier]).Value
}

New-Item -ItemType Directory -Path $reportDir -Force | Out-Null

$results = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    verifierProcessId = $PID
    runtimeRoot = $runtimeRoot
    runtimeAclProtected = $false
    runtimeAclError = ''
    hostScriptExists = Test-Path -LiteralPath $hostScript -PathType Leaf
    nativeExecutableExists = Test-Path -LiteralPath $nativeExe -PathType Leaf
    hostScriptTargetsNative = $false
    tasks = @()
    projectScopedLegacyManagers = @()
    pass = $false
}
try {
    Assert-ProtectedRuntime
    $results.runtimeAclProtected = $true
} catch {
    $results.runtimeAclError = $_.Exception.Message
}
if ($results.hostScriptExists) {
    $hostText = [IO.File]::ReadAllText($hostScript)
    if (Test-Path -LiteralPath $reconcilePath -PathType Leaf) {
        $reconcileText = [IO.File]::ReadAllText($reconcilePath)
        $results.hostScriptTargetsNative = $hostText.Contains('Auto-Reconcile.ps1') -and
            $reconcileText.Contains('bin\AISLiteNative.exe') -and
            $reconcileText.Contains('Start-Process -FilePath $nativeExe')
    }
}
foreach ($client in @('Claude')) {
    $name = "AISLite-Protected-$client"
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    $entry = [ordered]@{ name = $name; exists = [bool]$task; enabled = $false; actionMatches = $false; principal = $null; logonType = $null; runLevel = $null; principalMatches = $false; securityDescriptorProtected = $false; securityError = '' }
    if ($task) {
        $entry.enabled = ([string]$task.State -ne 'Disabled')
        $entry.principal = [string]$task.Principal.UserId
        $entry.logonType = [string]$task.Principal.LogonType
        $entry.runLevel = [string]$task.Principal.RunLevel
        try { $entry.principalMatches = (Resolve-AccountSid $entry.principal) -eq $taskUserSid } catch {}
        $expectedWscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
        $expectedArguments = '//B //Nologo "' + $hostScript + '" ' + $client
        $actions = @($task.Actions)
        $entry.actionMatches = $actions.Count -eq 1 -and [bool](@($actions | Where-Object {
            $execute = $_.PSObject.Properties['Execute']
            $arguments = $_.PSObject.Properties['Arguments']
            $null -ne $execute -and $null -ne $arguments -and
                [string]$execute.Value -eq $expectedWscript -and
                [string]$arguments.Value -eq $expectedArguments
        }).Count -gt 0)
        try {
            Assert-ProtectedTaskSecurity $taskUserSid
            $entry.securityDescriptorProtected = $true
        } catch {
            $entry.securityError = $_.Exception.Message
        }
    }
    $results.tasks += $entry
}
try {
    $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        # Do not report this verifier's own PowerShell host as a resident manager.
        $_.ProcessId -ne $PID -and
        $_.ExecutablePath -match '\\(python|powershell|pwsh)\.exe$' -and
        $_.CommandLine -and ($_.CommandLine.Contains($sourceRoot) -or $_.CommandLine.Contains($runtimeRoot))
    } | Select-Object ProcessId,Name,ExecutablePath)
    $results.projectScopedLegacyManagers = $processes
} catch {
    $results.projectScopedLegacyManagers = @(@{ inventoryError = $_.Exception.Message })
}
$results.pass = $results.runtimeAclProtected -and $results.hostScriptExists -and $results.nativeExecutableExists -and
    $results.hostScriptTargetsNative -and
    (@($results.tasks | Where-Object { -not ($_.exists -and $_.enabled -and $_.actionMatches -and
        $_.principalMatches -and $_.logonType -eq 'Interactive' -and $_.runLevel -eq 'Highest' -and
        $_.securityDescriptorProtected) }).Count -eq 0) -and
    (@($results.projectScopedLegacyManagers).Count -eq 0)

$path = Join-Path $reportDir ('native-task-verification-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
[IO.File]::WriteAllText($path,($results | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$results | ConvertTo-Json -Depth 8
Write-Host "Report: $path"
if (-not $results.pass) { exit 1 }
