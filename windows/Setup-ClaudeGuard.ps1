#Requires -Version 5.1
<#
.SYNOPSIS
    One-click setup & task migration helper for AI Switcher Lite (Claude + FlClash + WFP).
    Uses the current directory automatically; contains zero hardcoded user paths or secrets.

.EXAMPLE
    # Existing install moved to a flat root (updates scheduled task path + disables battery restrictions):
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

$root = Split-Path -Parent $PSScriptRoot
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
    $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $argsText = '//B //Nologo "' + $hostScript + '" Claude'
    $action = New-ScheduledTaskAction -Execute $wscript -Argument $argsText
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Set-ScheduledTask -TaskName $taskName -Action $action -Settings $settings | Out-Null
        Write-Host "Updated scheduled task \$taskName -> $hostScript (battery start allowed)." -ForegroundColor Green
    } else {
        $principal = New-ScheduledTaskPrincipal `
            -UserId "$env:USERDOMAIN\$env:USERNAME" `
            -LogonType Interactive `
            -RunLevel Highest
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings | Out-Null
        Write-Host "Registered scheduled task \$taskName -> $hostScript (battery start allowed)." -ForegroundColor Green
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
New-Item -ItemType Directory -Path $privateDir, $logsDir -Force | Out-Null

if ($UpdateTaskOnly) {
    foreach ($req in @($nativeExe, $watchdogExe, $wfpExe, $configPath, $manifestPath)) {
        if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
            throw "Required runtime file missing: $req"
        }
    }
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
foreach ($binFile in @($nativeExe, $watchdogExe, $wfpExe)) {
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
[IO.File]::WriteAllText($configPath, (($cfgObj | ConvertTo-Json -Depth 6) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $configPath"

# Build initial claude-manifest.txt
$rows = New-Object 'System.Collections.Generic.List[string]'
$tab = [string][char]9
foreach ($item in (Get-ChildItem -LiteralPath $claude.InstallLocation -Recurse -File -Filter '*.exe' | Sort-Object FullName)) {
    $rows.Add('p' + $tab + $item.FullName)
}
$sid = Resolve-AppContainerSid $claude.PackageFamilyName
if ($sid) { $rows.Add('s' + $tab + $sid) }
[IO.File]::WriteAllText($manifestPath, (($rows -join [Environment]::NewLine) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
Write-Host "Wrote $manifestPath ($($rows.Count) identities)"

# Apply fail-closed WFP lock & base filters
& (Join-Path $root 'windows\Wfp-Control.ps1') -Mode Lock -Apply -Root $root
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
