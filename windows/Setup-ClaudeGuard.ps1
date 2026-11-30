#Requires -Version 5.1
<#
.SYNOPSIS
    One-click setup & protected-runtime deployment helper for AI Switcher Lite.
    Deploys the elevated task's complete runtime beneath Program Files.

.EXAMPLE
    # Redeploy rebuilt artifacts and refresh the protected task without changing configuration:
    .\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly

.EXAMPLE
    # Fresh clone setup (interactive or parameterized):
    .\windows\Setup-ClaudeGuard.ps1 -ApprovedIp "203.0.113.20" -ApprovedNode "AIS-Approved-IP" -ControllerSecret "your-secret"
#>
[CmdletBinding()]
param(
    [switch]$UpdateTaskOnly,
    [string]$ApprovedIp = '',
    [string]$ApprovedNode = 'AIS-Approved-IP',
    [int]$ControllerPort = 9090,
    [string]$ControllerSecret = '',
    [string]$FlClashConfig = '',
    [switch]$SkipAudit
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$sourceRoot = Split-Path -Parent $PSScriptRoot
$runtimeRoot = Join-Path $env:ProgramFiles 'AISLite'
$taskName = 'AISLite-Protected-Claude'
$sourceHostScript = Join-Path $sourceRoot 'windows\Lite-Hidden-TaskHost.vbs'
$sourceReconciler = Join-Path $sourceRoot 'windows\Auto-Reconcile.ps1'
$sourceNativeExe = Join-Path $sourceRoot 'bin\AISLiteNative.exe'
$sourceWatchdogExe = Join-Path $sourceRoot 'bin\AISLiteWatchdog.exe'
$sourceWfpExe = Join-Path $sourceRoot 'bin\wfp_guard.exe'
$sourcePrivateDir = Join-Path $sourceRoot 'private'
$sourceLogsDir = Join-Path $sourceRoot 'logs'
$sourceConfigPath = Join-Path $sourcePrivateDir 'config.json'
$sourceManifestPath = Join-Path $sourcePrivateDir 'claude-manifest.txt'
$hostScript = Join-Path $runtimeRoot 'windows\Lite-Hidden-TaskHost.vbs'
$nativeExe = Join-Path $runtimeRoot 'bin\AISLiteNative.exe'
$watchdogExe = Join-Path $runtimeRoot 'bin\AISLiteWatchdog.exe'
$wfpExe = Join-Path $runtimeRoot 'bin\wfp_guard.exe'
$privateDir = Join-Path $runtimeRoot 'private'
$logsDir = Join-Path $runtimeRoot 'logs'
$configPath = Join-Path $privateDir 'config.json'
$manifestPath = Join-Path $privateDir 'claude-manifest.txt'
$administratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$ownerRightsSid = [Security.Principal.SecurityIdentifier]::new('S-1-3-4')
$taskIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$taskUserName = $taskIdentity.Name
$taskUserSid = $taskIdentity.User.Value
$taskUserSecurityIdentifier = [Security.Principal.SecurityIdentifier]::new($taskUserSid)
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

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator PowerShell is required to register/update the protected scheduled task and WFP rules.'
    }
}

function Assert-PlainItem([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse point refused in protected runtime: $Path"
    }
    return $item
}

function Assert-AclDoesNotGrant([string]$Path, [int64]$RightsMask) {
    $item = Assert-PlainItem $Path
    $acl = Get-Acl -LiteralPath $item.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($unprivilegedSids.Contains($owner)) {
        throw "Unprivileged owner refused on protected path: $($item.FullName)"
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $unprivilegedSids.Contains($rule.IdentityReference.Value) -and
            (([int64]$rule.FileSystemRights -band $RightsMask) -ne 0)) {
            throw "Unprivileged write permission refused on protected path: $($item.FullName)"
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
        if ($index -gt 0) {
            Assert-AclDoesNotGrant $components[$index - 1] $deleteChildMask
        }
    }
}

function Set-ProtectedItemAcl([string]$Path) {
    $item = Assert-PlainItem $Path
    $isDirectory = [bool]$item.PSIsContainer
    $acl = if ($isDirectory) {
        [Security.AccessControl.DirectorySecurity]::new()
    } else {
        [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = if ($isDirectory) {
        [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        [Security.AccessControl.InheritanceFlags]::None
    }
    foreach ($sid in @($administratorsSid, $systemSid)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritance,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($rule)
    }
    $readerRule = [Security.AccessControl.FileSystemAccessRule]::new(
        $taskUserSecurityIdentifier, [Security.AccessControl.FileSystemRights]::ReadAndExecute, $inheritance,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow)
    [void]$acl.AddAccessRule($readerRule)
    # OWNER RIGHTS suppresses an owner's implicit WRITE_DAC grant. This keeps a
    # split-token user's medium token read-only even if Windows assigns it ownership.
    $ownerRule = [Security.AccessControl.FileSystemAccessRule]::new(
        $ownerRightsSid, [Security.AccessControl.FileSystemRights]::ReadAndExecute, $inheritance,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow)
    [void]$acl.AddAccessRule($ownerRule)
    $acl.SetOwner($administratorsSid)
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
}

function Assert-ProtectedRuntime {
    $rootItem = Assert-PlainItem $runtimeRoot
    $items = @($rootItem) + @(Get-ChildItem -LiteralPath $runtimeRoot -Force -Recurse)
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Reparse point refused in protected runtime: $($item.FullName)"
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
        if (-not $hasOwnerRights) {
            throw "Runtime item does not constrain owner rights: $($item.FullName)"
        }
    }
    $runtimeOwner = (Get-Acl -LiteralPath $runtimeRoot).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($runtimeOwner -ne $administratorsSid.Value) {
        throw "Protected runtime owner must be BUILTIN\Administrators: $runtimeRoot"
    }
}

function Install-ProtectedRuntime([switch]$RefreshState) {
    Assert-ProtectedAncestorChain
    if (Test-Path -LiteralPath $runtimeRoot) {
        Assert-ProtectedRuntime
    } else {
        New-Item -ItemType Directory -Path $runtimeRoot | Out-Null
        Set-ProtectedItemAcl $runtimeRoot
    }
    foreach ($directory in @('windows', 'bin', 'private', 'logs', 'reports', 'backups')) {
        $path = Join-Path $runtimeRoot $directory
        if (Test-Path -LiteralPath $path) {
            [void](Assert-PlainItem $path)
        } else {
            New-Item -ItemType Directory -Path $path | Out-Null
        }
        Set-ProtectedItemAcl $path
    }
    $copies = @(
        [pscustomobject]@{ Source = $sourceHostScript; Destination = $hostScript },
        [pscustomobject]@{ Source = $sourceReconciler; Destination = (Join-Path $runtimeRoot 'windows\Auto-Reconcile.ps1') },
        [pscustomobject]@{ Source = $sourceNativeExe; Destination = $nativeExe },
        [pscustomobject]@{ Source = $sourceWatchdogExe; Destination = $watchdogExe },
        [pscustomobject]@{ Source = $sourceWfpExe; Destination = $wfpExe }
    )
    if ($RefreshState -or -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        $copies += [pscustomobject]@{ Source = $sourceConfigPath; Destination = $configPath }
    }
    if ($RefreshState -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        $copies += [pscustomobject]@{ Source = $sourceManifestPath; Destination = $manifestPath }
    }
    foreach ($entry in $copies) {
        if (-not (Test-Path -LiteralPath $entry.Source -PathType Leaf)) {
            throw "Required deployment source missing: $($entry.Source)"
        }
        if (Test-Path -LiteralPath $entry.Destination) { [void](Assert-PlainItem $entry.Destination) }
        Copy-Item -LiteralPath $entry.Source -Destination $entry.Destination -Force
        Set-ProtectedItemAcl $entry.Destination
    }
    foreach ($directory in @('windows', 'bin')) {
        $unexpected = @(Get-ChildItem -LiteralPath (Join-Path $runtimeRoot $directory) -Force -Recurse |
            Where-Object { $_.PSIsContainer })
        if ($unexpected.Count -gt 0) {
            throw "Unexpected directory in protected runtime: $($unexpected[0].FullName)"
        }
    }
    $allowedCode = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in ($copies | Where-Object { $_.Destination.StartsWith((Join-Path $runtimeRoot 'windows')) -or
            $_.Destination.StartsWith((Join-Path $runtimeRoot 'bin')) })) {
        [void]$allowedCode.Add([IO.Path]::GetFullPath($entry.Destination))
    }
    foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $runtimeRoot 'windows'),
            (Join-Path $runtimeRoot 'bin') -File)) {
        if (-not $allowedCode.Contains([IO.Path]::GetFullPath($file.FullName))) {
            throw "Unexpected executable input in protected runtime: $($file.FullName)"
        }
    }
    foreach ($item in @((Get-Item -LiteralPath $runtimeRoot -Force)) +
        @(Get-ChildItem -LiteralPath $runtimeRoot -Force -Recurse)) {
        Set-ProtectedItemAcl $item.FullName
    }
    Assert-ProtectedRuntime
}

function Get-RegisteredTaskCom {
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    return $scheduler.GetFolder('\').GetTask("\$taskName")
}

function Assert-ProtectedTaskSecurity {
    $registered = Get-RegisteredTaskCom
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
        if ($sid -eq $taskUserSid -and (($mask -band $taskExecuteMask) -ne 0)) {
            $principalCanRun = $true
        }
    }
    if (-not $principalCanRun) { throw 'Scheduled task user cannot run the protected launcher.' }
}

function Resolve-AccountSid([string]$Account) {
    if ($Account.StartsWith('S-1-', [StringComparison]::OrdinalIgnoreCase)) { return $Account }
    return ([Security.Principal.NTAccount]::new($Account)).Translate(
        [Security.Principal.SecurityIdentifier]).Value
}

function Assert-ProtectedTaskRegistration {
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    $actions = @($task.Actions)
    $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $expectedArguments = '//B //Nologo "' + $hostScript + '" Claude'
    if ($actions.Count -ne 1 -or [string]$actions[0].Execute -ne $wscript -or
        [string]$actions[0].Arguments -ne $expectedArguments) {
        throw 'Scheduled task action does not exactly match the protected runtime.'
    }
    if ((Resolve-AccountSid ([string]$task.Principal.UserId)) -ne $taskUserSid -or
        [string]$task.Principal.LogonType -ne 'Interactive' -or
        [string]$task.Principal.RunLevel -ne 'Highest' -or [string]$task.State -eq 'Disabled') {
        throw 'Scheduled task principal or enabled state is invalid.'
    }
    Assert-ProtectedTaskSecurity
}

function Register-ProtectedTask {
    if (-not (Test-Path -LiteralPath $hostScript -PathType Leaf)) {
        throw "Missing task host script: $hostScript"
    }
    $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $argsText = '//B //Nologo "' + $hostScript + '" Claude'
    $action = New-ScheduledTaskAction -Execute $wscript -Argument $argsText
    $settings = New-ScheduledTaskSettingsSet `
        -Disable `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    $principal = New-ScheduledTaskPrincipal `
        -UserId $taskUserName `
        -LogonType Interactive `
        -RunLevel Highest
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Set-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
    } else {
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
    }
    $taskSddl = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;$taskUserSid)"
    $registered = Get-RegisteredTaskCom
    # TASK_DONT_ADD_PRINCIPAL_ACE prevents Task Scheduler from restoring a
    # same-user write ACE after applying the read/execute-only principal ACE.
    $registered.SetSecurityDescriptor($taskSddl, 0x10)
    Assert-ProtectedTaskSecurity
    Enable-ScheduledTask -TaskName $taskName | Out-Null
    Assert-ProtectedTaskRegistration
    Write-Host "Registered protected scheduled task \$taskName -> $hostScript (battery start allowed)." -ForegroundColor Green
}

function Remove-ExistingProtectedTask {
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) {
        Disable-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue | Out-Null
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
}

function Resolve-ClaudePackage {
    $packages = @(Get-AppxPackage -Name Claude -ErrorAction Stop |
        Where-Object { $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' } |
        Sort-Object Version -Descending)
    foreach ($pkg in $packages) {
        $exe = Join-Path $pkg.InstallLocation 'app\claude.exe'
        if (Test-Path -LiteralPath $exe -PathType Leaf) {
            return [pscustomobject]@{
                Exe = $exe
                InstallLocation = $pkg.InstallLocation
                PackageFamilyName = $pkg.PackageFamilyName
            }
        }
    }
    throw 'Microsoft Store Claude Desktop (Claude_pzs8sxrjxfjjc) was not found. Install Claude Desktop first.'
}

function Resolve-AppContainerSid([string]$PackageFamilyName) {
    $regPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
    if (Test-Path -LiteralPath $regPath) {
        foreach ($key in Get-ChildItem -LiteralPath $regPath -ErrorAction SilentlyContinue) {
            $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
            if ($props -and $props.PSObject.Properties['Moniker'] -and
                [string]$props.Moniker -eq $PackageFamilyName) {
                return $key.PSChildName
            }
        }
    }
    return ''
}

Assert-Admin
New-Item -ItemType Directory -Path $sourcePrivateDir, $sourceLogsDir -Force | Out-Null

if ($UpdateTaskOnly) {
    foreach ($req in @($sourceHostScript, $sourceReconciler, $sourceNativeExe, $sourceWatchdogExe,
            $sourceWfpExe, $sourceConfigPath, $sourceManifestPath)) {
        if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
            throw "Required runtime file missing: $req"
        }
    }
    Remove-ExistingProtectedTask
    Install-ProtectedRuntime
    Register-ProtectedTask
    if (-not $SkipAudit) {
        Write-Host 'Running AISLiteNative.exe --audit ...'
        & $nativeExe --audit
        if ($LASTEXITCODE -ne 0) { throw 'AISLiteNative.exe --audit failed. Check logs\native-lite.log.' }
    }
    Write-Host 'Migration complete. You can now launch Claude via Open-Claude.cmd or Start Menu.' -ForegroundColor Green
    exit 0
}

# Full first-time setup
foreach ($binFile in @($sourceNativeExe, $sourceWatchdogExe, $sourceWfpExe)) {
    if (-not (Test-Path -LiteralPath $binFile -PathType Leaf)) {
        throw "Missing binary: $binFile. Build native binaries first with .\windows\Build-Native.ps1 (see README.md)."
    }
}

$claude = Resolve-ClaudePackage
Write-Host "Found Claude Desktop: $($claude.Exe)"

if ([string]::IsNullOrWhiteSpace($FlClashConfig)) {
    $defaultFlClash = Join-Path $env:APPDATA 'com.follow\clash\config.yaml'
    if (Test-Path -LiteralPath $defaultFlClash -PathType Leaf) {
        $FlClashConfig = $defaultFlClash
    } else {
        $FlClashConfig = Read-Host 'Path to FlClash active config.yaml'
    }
}
if ([string]::IsNullOrWhiteSpace($ApprovedIp)) {
    $ApprovedIp = Read-Host 'Approved fixed exit IPv4 (e.g. 203.0.113.20)'
}
if ([string]::IsNullOrWhiteSpace($ControllerSecret)) {
    $ControllerSecret = Read-Host 'FlClash controller secret (non-empty token)'
}

$cfgObj = [ordered]@{
    proxy_port = 17892
    flclash_config_file = $FlClashConfig
    controller_port = $ControllerPort
    gateway_port = 17891
    approved_ip = $ApprovedIp.Trim()
    approved_node = $ApprovedNode.Trim()
    controller_secret = $ControllerSecret.Trim()
    claude_exe = $claude.Exe
    require_tun = $true
}
[IO.File]::WriteAllText($sourceConfigPath, (($cfgObj | ConvertTo-Json -Depth 6) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $sourceConfigPath"

# Build initial claude-manifest.txt
$rows = New-Object 'System.Collections.Generic.List[string]'
$tab = [string][char]9
foreach ($item in (Get-ChildItem -LiteralPath $claude.InstallLocation -Recurse -File -Filter '*.exe' | Sort-Object FullName)) {
    $rows.Add('p' + $tab + $item.FullName)
}
$sid = Resolve-AppContainerSid $claude.PackageFamilyName
if ($sid) { $rows.Add('s' + $tab + $sid) }
[IO.File]::WriteAllText($sourceManifestPath, (($rows -join [Environment]::NewLine) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $sourceManifestPath ($($rows.Count) identities)"

Remove-ExistingProtectedTask
Install-ProtectedRuntime -RefreshState
Write-Host "Protected runtime deployed to $runtimeRoot" -ForegroundColor Green

# Apply fail-closed WFP lock & base filters
& (Join-Path $sourceRoot 'windows\Wfp-Control.ps1') -Mode Lock -Apply -Root $runtimeRoot
& $wfpExe install $manifestPath 17891 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to install WFP base filters.' }
Write-Host 'WFP persistent lock and base filters installed.' -ForegroundColor Green

Register-ProtectedTask

if (-not $SkipAudit) {
    Write-Host 'Running AISLiteNative.exe --audit ...'
    & $nativeExe --audit
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Preflight audit failed (check FlClash listener 127.0.0.1:17892, approved IP, and logs\native-lite.log).'
        exit 1
    }
}
Write-Host 'Setup complete! Launch Claude via Open-Claude.cmd.' -ForegroundColor Green
