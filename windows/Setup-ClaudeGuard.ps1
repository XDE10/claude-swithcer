#Requires -Version 5.1
<#
.SYNOPSIS
    One-click setup & task migration helper for AI Switcher Lite (Claude + FlClash + WFP).
    Installs the trusted build and configuration under Windows Program Files.

.EXAMPLE
    # Re-register an existing protected Program Files installation:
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
    [string]$FlClashCorePath = '',
    [switch]$SkipAudit
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$sourceRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Protected-Runtime.ps1')
$root = Get-ProtectedRuntimeRoot
$taskName = 'AISLite-Protected-Claude'
$hostScript = Join-Path $root 'windows\Lite-Hidden-TaskHost.vbs'
$nativeExe = Join-Path $root 'bin\AISLiteNative.exe'
$watchdogExe = Join-Path $root 'bin\AISLiteWatchdog.exe'
$wfpExe = Join-Path $root 'bin\wfp_guard.exe'
$privateDir = Join-Path $root 'private'
$logsDir = Join-Path $root 'logs'
$configPath = Join-Path $privateDir 'config.json'
$manifestPath = Join-Path $privateDir 'claude-manifest.txt'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator PowerShell is required to register/update the protected scheduled task and WFP rules.'
    }
}

function Register-ProtectedTask {
    if (-not (Test-Path -LiteralPath $hostScript -PathType Leaf)) {
        throw "Missing task host script: $hostScript"
    }
    $wscript = Join-Path ([Environment]::SystemDirectory) 'wscript.exe'
    $argsText = '//B //Nologo "' + $hostScript + '" Claude'
    $action = New-ScheduledTaskAction -Execute $wscript -Argument $argsText -WorkingDirectory $root
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    $settings.Enabled = $false
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-ScheduledTaskPrincipal -UserId $identity.User.Value -LogonType Interactive -RunLevel Highest
    $existing = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($existing) {
        Set-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings | Out-Null
    } else {
        Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings | Out-Null
    }
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $registered = $scheduler.GetFolder('\').GetTask($taskName)
    # The interactive account can read/run the task. Only administrators and
    # SYSTEM own and update it. Do not add the scheduler's default principal ACE.
    $registered.SetSecurityDescriptor("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$($identity.User.Value))", 0x10)
    Enable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null
    Write-Host "Registered scheduled task \$taskName -> $hostScript (battery start allowed)."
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

function Get-LoopbackListenerOwner([int]$Port) {
    $listeners = @(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $Port -ErrorAction Stop)
    if ($listeners.Count -ne 1 -or -not $listeners[0].OwningProcess) {
        throw "Expected one IPv4 loopback listener on port $Port."
    }
    return [int]$listeners[0].OwningProcess
}

function Resolve-FlClashIdentity([int]$Port) {
    $controllerOwner = Get-LoopbackListenerOwner $Port
    $proxyOwner = Get-LoopbackListenerOwner 17892
    if ($controllerOwner -ne $proxyOwner) {
        throw 'The FlClash controller and dedicated proxy listeners must have the same owner.'
    }
    $process = Get-Process -Id $controllerOwner -ErrorAction Stop
    try { $processPath = $process.Path } catch { throw 'Cannot read the FlClash process image path.' }
    if ([string]::IsNullOrWhiteSpace($processPath)) { throw 'Cannot read the FlClash process image path.' }
    $image = Get-Item -LiteralPath $processPath -Force
    if ($image -isnot [IO.FileInfo] -or $image.Length -le 0 -or $image.Length -gt 128MB -or
        ($image.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The FlClash process image must be a regular file no larger than 128 MiB.'
    }
    for ($item = $image.Directory; $null -ne $item; $item = $item.Parent) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "The FlClash process image path cannot contain a reparse point: $($item.FullName)"
        }
    }

    $processInfo = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $controllerOwner"
    if ($null -eq $processInfo) { throw 'Cannot inspect the FlClash process owner.' }
    $owner = Invoke-CimMethod -InputObject $processInfo -MethodName GetOwnerSid
    $taskUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($owner.ReturnValue -ne 0) { throw 'Cannot read the FlClash process owner.' }
    $serviceMode = $process.SessionId -eq 0
    if ($serviceMode) {
        $service = Get-CimInstance Win32_Service -Filter "Name = 'FlClashHelperService'"
        if (-not $service -or $service.StartName -ne 'LocalSystem' -or
            $service.State -ne 'Running' -or $owner.Sid -ne 'S-1-5-18' -or
            $service.ProcessId -ne $processInfo.ParentProcessId) {
            throw 'Cannot verify the registered LocalSystem FlClash helper service.'
        }
        if ($service.PathName -notmatch '^\s*(?:"([^"]+\.exe)"|([^"]+?\.exe))(?:\s|$)') {
            throw 'Cannot resolve the FlClash helper service image.'
        }
        $helperPath = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        $expectedPath = Join-Path ([IO.Path]::GetDirectoryName($helperPath)) 'FlClashCore.exe'
    } else {
        if ($owner.Sid -ne $taskUserSid -or $process.SessionId -ne (Get-Process -Id $PID).SessionId) {
            throw 'Interactive FlClash must run in the same account and session as setup.'
        }
        if (-not $FlClashCorePath) {
            throw 'Specify the trusted interactive FlClashCore.exe with -FlClashCorePath.'
        }
        $expectedPath = [IO.Path]::GetFullPath($FlClashCorePath)
    }
    if ($image.FullName -ne $expectedPath) { throw 'The controller image differs from the trusted FlClash core path.' }
    $digest = (Get-FileHash -LiteralPath $image.FullName -Algorithm SHA256).Hash.ToLowerInvariant()

    if ((Get-LoopbackListenerOwner $Port) -ne $controllerOwner -or
        (Get-LoopbackListenerOwner 17892) -ne $controllerOwner -or $process.HasExited) {
        throw 'FlClash listener ownership changed during setup.'
    }
    return [pscustomobject]@{
        Exe = $image.FullName
        Sha256 = $digest
        ServiceMode = $serviceMode
        UserSid = $taskUserSid
    }
}

function Resolve-AppContainerSid([string]$PackageFamilyName) {
    if ([string]::IsNullOrWhiteSpace($PackageFamilyName)) { throw 'Package family name is required.' }
    if (-not ('AISLite.PackageIdentityNative' -as [type])) {
        Add-Type -Namespace AISLite -Name PackageIdentityNative -MemberDefinition @'
[DllImport("userenv.dll", CharSet = CharSet.Unicode)]
public static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
[DllImport("advapi32.dll")]
public static extern IntPtr FreeSid(IntPtr sid);
'@
    }
    $nativeSid = [IntPtr]::Zero
    $result = [AISLite.PackageIdentityNative]::DeriveAppContainerSidFromAppContainerName(
        $PackageFamilyName, [ref]$nativeSid)
    if ($result -ne 0 -or $nativeSid -eq [IntPtr]::Zero) {
        throw "Cannot derive the package SID for $PackageFamilyName (HRESULT 0x$($result.ToString('x8')))."
    }
    try { return ([Security.Principal.SecurityIdentifier]::new($nativeSid)).Value }
    finally { [void][AISLite.PackageIdentityNative]::FreeSid($nativeSid) }
}

function Assert-ManifestPackageSid([string]$Path, [string]$ExpectedSid) {
    $expected = [Security.Principal.SecurityIdentifier]::new($ExpectedSid)
    $sidRows = @([IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8) | ForEach-Object {
        $line = $_.TrimStart([char]0xfeff)
        if ($line.StartsWith('s' + [char]9)) { $line.Substring(2) }
    })
    if ($sidRows.Count -ne 1) { throw "WFP manifest must contain exactly one Claude package SID: $Path" }
    try { $actual = [Security.Principal.SecurityIdentifier]::new($sidRows[0]) }
    catch { throw "WFP manifest contains an invalid Claude package SID: $Path" }
    if (-not $actual.Equals($expected)) { throw "WFP manifest contains the wrong Claude package SID: $Path" }
}

function Invoke-RuntimeMaintenance([scriptblock]$Maintenance) {
    $mutex = [Threading.Mutex]::new($false, 'Global\AISLiteNative-AutoReconcile')
    $held = $false
    try {
        try { $held = $mutex.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $held = $true }
        if (-not $held) { throw 'Protected startup is busy.' }
        if (Get-Process -Name AISLiteNative,AISLiteWatchdog,Claude -ErrorAction SilentlyContinue) {
            throw 'Close Claude and wait for the protected session to finish before setup.'
        }
        $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
        if ($task) {
            Disable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null
            Stop-ScheduledTask -TaskName $taskName -TaskPath '\'
        }
        & $Maintenance
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Assert-InstalledRuntime {
    Assert-ProtectedRuntimeTree $root -Root
    foreach ($file in @($nativeExe, $watchdogExe, $wfpExe, $hostScript, $configPath, $manifestPath,
            (Join-Path $root 'windows\Auto-Reconcile.ps1'), (Join-Path $root 'windows\Wfp-Control.ps1'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing installed runtime file: $file" }
    }
    Assert-ManifestPackageSid $manifestPath (Resolve-AppContainerSid 'Claude_pzs8sxrjxfjjc')
}

function Invoke-SetupAudit {
    if (-not $SkipAudit) {
        & $nativeExe --audit
        if ($LASTEXITCODE -ne 0) { throw "Native preflight failed. See $logsDir\native-lite.log." }
    }
}

Assert-Admin
if ($UpdateTaskOnly) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw 'Run full setup once to migrate to the protected Program Files runtime.'
    }
    Assert-InstalledRuntime
    Invoke-RuntimeMaintenance {
        $inspection = & (Join-Path $root 'windows\Wfp-Control.ps1') -Mode Inspect -Root $root
        if (-not $inspection.locked) { throw 'Existing WFP lock is incomplete.' }
        Invoke-SetupAudit
        Register-ProtectedTask
    }
    exit 0
}

$runtimeFiles = @('bin\AISLiteNative.exe','bin\AISLiteWatchdog.exe','bin\wfp_guard.exe','bin\wfp_guard.sha256',
    'windows\Lite-Hidden-TaskHost.vbs','windows\Auto-Reconcile.ps1','windows\Wfp-Control.ps1')
foreach ($relative in $runtimeFiles) {
    $file = Get-Item -LiteralPath (Join-Path $sourceRoot $relative) -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular build artifact or script: $relative"
    }
}
$sourcePin = [IO.File]::ReadAllText((Join-Path $sourceRoot 'bin\wfp_guard.sha256')).Trim()
if ($sourcePin -ne (Get-FileHash -LiteralPath (Join-Path $sourceRoot 'bin\wfp_guard.exe') -Algorithm SHA256).Hash) {
    throw 'WFP helper does not match its build pin. Rebuild with -BuildWfpGuard.'
}

# Keep values from the existing ACL-protected configuration during upgrades.
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    Assert-ProtectedRuntimeTree $root -Root
    $prior = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (!$PSBoundParameters.ContainsKey('FlClashConfig')) { $FlClashConfig = [string]$prior.flclash_config_file }
    if (!$PSBoundParameters.ContainsKey('ApprovedIp')) { $ApprovedIp = [string]$prior.approved_ip }
    if (!$PSBoundParameters.ContainsKey('ApprovedNode')) { $ApprovedNode = [string]$prior.approved_node }
    if (!$PSBoundParameters.ContainsKey('ControllerPort')) { $ControllerPort = [int]$prior.controller_port }
    if (!$PSBoundParameters.ContainsKey('ControllerSecret')) { $ControllerSecret = [string]$prior.controller_secret }
    if (!$PSBoundParameters.ContainsKey('FlClashCorePath') -and $prior.PSObject.Properties['flclash_exe']) {
        $FlClashCorePath = [string]$prior.flclash_exe
    }
}

$claude = Resolve-ClaudePackage
$sid = Resolve-AppContainerSid $claude.PackageFamilyName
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
$flclash = Resolve-FlClashIdentity $ControllerPort
Write-Host "Pinned FlClash identity: $($flclash.Exe)"

$cfgObj = [ordered]@{
    proxy_port = 17892
    flclash_config_file = $FlClashConfig
    controller_port = $ControllerPort
    gateway_port = 17891
    approved_ip = $ApprovedIp.Trim()
    approved_node = $ApprovedNode.Trim()
    controller_secret = $ControllerSecret.Trim()
    claude_exe = $claude.Exe
    flclash_exe = $flclash.Exe
    flclash_sha256 = $flclash.Sha256
    flclash_service = $flclash.ServiceMode
    task_user_sid = $flclash.UserSid
    require_tun = $true
}

# Discover identities before disabling the old launcher or changing files.
$rows = [System.Collections.Generic.List[string]]::new()
$tab = [string][char]9
foreach ($item in (Get-ChildItem -LiteralPath $claude.InstallLocation -Recurse -File -Filter '*.exe' | Sort-Object FullName)) {
    $rows.Add('p' + $tab + $item.FullName)
}
$rows.Add('s' + $tab + $sid)

Invoke-RuntimeMaintenance {
    Initialize-ProtectedRuntime $root
    foreach ($name in @('bin','windows','private','logs')) {
        [void][IO.Directory]::CreateDirectory((Join-Path $root $name))
    }
    foreach ($relative in $runtimeFiles) {
        # Copy file data into new protected files without importing source ACLs.
        [IO.File]::WriteAllBytes((Join-Path $root $relative), [IO.File]::ReadAllBytes((Join-Path $sourceRoot $relative)))
    }
    $launcherAcl = Get-Acl -LiteralPath $nativeExe
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $launcherAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'ReadAndExecute', 'Allow'))
    Set-Acl -LiteralPath $nativeExe -AclObject $launcherAcl

    [IO.File]::WriteAllText($configPath, (($cfgObj | ConvertTo-Json -Depth 6) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($manifestPath, (($rows -join [Environment]::NewLine) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
    Assert-InstalledRuntime

    & (Join-Path $root 'windows\Wfp-Control.ps1') -Mode Lock -Apply -Root $root
    & $wfpExe install $manifestPath 17891 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to install WFP base filters.' }
    Invoke-SetupAudit
    Register-ProtectedTask
}
Write-Host 'Setup complete! Launch Claude via Open-Claude.cmd.'
