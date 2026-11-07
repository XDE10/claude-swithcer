#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ProjectRoot = 'D:\AI-Switcher\AI_Switcher_Lite_FlClashOnly',
    [string]$PreviousProjectRoot = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly',
    [string]$TargetRoot = 'D:\AI-Switcher'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ProjectRoot = [IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\')
$TargetRoot = [IO.Path]::GetFullPath($TargetRoot).TrimEnd('\')
if (-not (Test-Path -LiteralPath $ProjectRoot -PathType Container)) {
    throw "Project root not found: $ProjectRoot"
}
if ($ProjectRoot -eq $TargetRoot) {
    throw 'Source and target roots must differ.'
}

$reportDir = Join-Path $ProjectRoot 'reports\path-migration'
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportPath = Join-Path $reportDir "directory-inventory-$stamp.json"
$appDirectory = Join-Path $TargetRoot 'AI_Switcher_Lite_FlClashOnly'
$gitCheckout = Join-Path $TargetRoot 'claude-swithcer'

$excluded = '\\(reports|logs|runtime|backups|\.git)\\'
$files = @(Get-ChildItem -LiteralPath $ProjectRoot -Force -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch $excluded })

$report = [ordered]@{
    kind = 'READ_ONLY_DIRECTORY_MIGRATION_INVENTORY'
    checkedAt = (Get-Date).ToString('o')
    projectRoot = $ProjectRoot
    targetRoot = $TargetRoot
    previousProjectRoot = $PreviousProjectRoot
    layout = [ordered]@{
        installedProject = [ordered]@{
            path = $appDirectory
            exists = (Test-Path -LiteralPath $appDirectory -PathType Container)
            matchesProjectRoot = ($ProjectRoot.TrimEnd('\') -eq $appDirectory.TrimEnd('\'))
        }
        gitCheckout = [ordered]@{
            path = $gitCheckout
            exists = (Test-Path -LiteralPath $gitCheckout -PathType Container)
            hasGit = (Test-Path -LiteralPath (Join-Path $gitCheckout '.git'))
            branch = $null
            commit = $null
            workingTreeClean = $null
        }
    }
    target = [ordered]@{
        exists = (Test-Path -LiteralPath $TargetRoot -PathType Container)
        entries = @()
    }
    rootDirectories = @()
    privateFiles = @()
    configCandidates = @()
    configPropertyNames = @()
    configPathValues = @()
    wfpManifests = @()
    helperBinaries = @()
    protectedTasks = @()
    allTasksReferencingProjectRoots = @()
    appxPackages = @()
    uninstallEntries = @()
    runningClientProcesses = @()
    oldRootReferences = @()
    warnings = @()
    verdict = 'INVENTORY_ONLY_NO_SYSTEM_CHANGES'
}

if ($report.layout.gitCheckout.hasGit) {
    $gitCommand = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($null -ne $gitCommand) {
        $branchName = (& $gitCommand.Source -C $gitCheckout branch --show-current 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) { $report.layout.gitCheckout.branch = $branchName }
        $commitId = (& $gitCommand.Source -C $gitCheckout rev-parse HEAD 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) { $report.layout.gitCheckout.commit = $commitId }
        $statusLines = @(& $gitCommand.Source -C $gitCheckout status --porcelain 2>$null)
        if ($LASTEXITCODE -eq 0) { $report.layout.gitCheckout.workingTreeClean = ($statusLines.Count -eq 0) }
    }
}

if ($report.target.exists) {
    $report.target.entries = @(Get-ChildItem -LiteralPath $TargetRoot -Force -ErrorAction SilentlyContinue |
        Select-Object Name, FullName, Mode, Length)
}

foreach ($name in @('bin','private','windows','logs','reports','runtime','backups','tests')) {
    $path = Join-Path $ProjectRoot $name
    $report.rootDirectories += [ordered]@{
        name = $name
        exists = (Test-Path -LiteralPath $path -PathType Container)
    }
}

$report.privateFiles = @($files | Where-Object {
    $_.FullName.StartsWith((Join-Path $ProjectRoot 'private') + '\',[StringComparison]::OrdinalIgnoreCase)
} | ForEach-Object {
    [ordered]@{
        path = $_.FullName.Substring($ProjectRoot.Length + 1)
        bytes = $_.Length
        extension = $_.Extension
    }
})

$configFiles = @($files | Where-Object {
    $_.Name -match '(?i)(^config.*\.json$|.*config.*\.json$|.*settings.*\.json$)'
})
$report.configCandidates = @($configFiles | ForEach-Object {
    [ordered]@{
        path = $_.FullName.Substring($ProjectRoot.Length + 1)
        bytes = $_.Length
    }
})

foreach ($file in $configFiles) {
    if ($file.Length -gt 2MB) {
        $report.warnings += "Skipped oversized JSON config: $($file.FullName.Substring($ProjectRoot.Length + 1))"
        continue
    }
    try {
        $json = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $relative = $file.FullName.Substring($ProjectRoot.Length + 1)
        foreach ($property in $json.PSObject.Properties) {
            $report.configPropertyNames += "$relative :: $($property.Name)"
            if ($property.Name -match '(?i)(path|file|exe|dir|root|yaml|manifest)$' -and
                $property.Name -notmatch '(?i)(secret|token|password|credential|privatekey)' -and
                $property.Value -is [string] -and
                -not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
                $report.configPathValues += [ordered]@{
                    file = $relative
                    key = $property.Name
                    value = [string]$property.Value
                }
            }
        }
    } catch {
        $report.warnings += "Could not parse JSON config: $($file.FullName.Substring($ProjectRoot.Length + 1))"
    }
}

$manifestFiles = @($files | Where-Object {
    $_.Name -match '(?i)manifest' -and $_.Extension -match '(?i)^\.(txt|manifest|json|yaml|yml)$'
})
foreach ($file in $manifestFiles) {
    $relative = $file.FullName.Substring($ProjectRoot.Length + 1)
    $paths = @()
    if ($file.Extension -match '(?i)^\.(txt|manifest)$') {
        try {
            foreach ($line in [IO.File]::ReadLines($file.FullName)) {
                if ($line -match '^[ps]\t(.+)$') { $paths += $Matches[1] }
            }
        } catch {
            $report.warnings += "Could not read manifest: $relative"
        }
    }
    $report.wfpManifests += [ordered]@{
        path = $relative
        bytes = $file.Length
        identityCount = $paths.Count
        identities = @($paths | Select-Object -Unique)
    }
}

foreach ($name in @('AISLiteNative.exe','AISLiteWatchdog.exe','wfp_guard.exe','KiroWfp.exe')) {
    $found = @($files | Where-Object { $_.Name -ieq $name })
    foreach ($file in $found) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $report.helperBinaries += [ordered]@{
            name = $name
            path = $file.FullName.Substring($ProjectRoot.Length + 1)
            bytes = $file.Length
            sha256 = $hash
        }
    }
}

$allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
foreach ($candidate in $allTasks) {
    $matchedActions = @()
    foreach ($action in $candidate.Actions) {
        $parts = @()
        foreach ($propertyName in @('Execute','Arguments','WorkingDirectory','ClassId','Data')) {
            $property = $action.PSObject.Properties[$propertyName]
            if ($null -ne $property -and $null -ne $property.Value) {
                $value = [string]$property.Value
                if (-not [string]::IsNullOrWhiteSpace($value)) { $parts += $value }
            }
        }
        $actionText = $parts -join ' '
        if ($actionText.IndexOf($PreviousProjectRoot,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $actionText.IndexOf($ProjectRoot,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $matchedActions += [ordered]@{ text = $actionText }
        }
    }
    if ($matchedActions.Count -gt 0) {
        $report.allTasksReferencingProjectRoots += [ordered]@{
            taskPath = [string]$candidate.TaskPath
            taskName = [string]$candidate.TaskName
            state = [string]$candidate.State
            actions = $matchedActions
        }
    }
}

foreach ($client in @('Claude','Kiro')) {
    $taskName = "AISLite-Protected-$client"
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -eq $task) {
        $report.protectedTasks += [ordered]@{ name = $taskName; exists = $false }
        continue
    }
    $actions = @()
    foreach ($action in $task.Actions) {
        $execute = ''
        $arguments = ''
        if ($null -ne $action.PSObject.Properties['Execute']) {
            $execute = [string]$action.PSObject.Properties['Execute'].Value
        }
        if ($null -ne $action.PSObject.Properties['Arguments']) {
            $arguments = [string]$action.PSObject.Properties['Arguments'].Value
        }
        $actions += [ordered]@{ execute = $execute; arguments = $arguments }
    }
    $report.protectedTasks += [ordered]@{
        name = $taskName
        exists = $true
        state = [string]$task.State
        enabled = [bool]$task.Settings.Enabled
        principal = [string]$task.Principal.UserId
        runLevel = [string]$task.Principal.RunLevel
        actions = $actions
    }
}

foreach ($pattern in @('*Claude*','*Kiro*')) {
    try {
        $packages = @(Get-AppxPackage -Name $pattern -ErrorAction Stop)
        foreach ($package in $packages) {
            $report.appxPackages += [ordered]@{
                name = $package.Name
                version = [string]$package.Version
                installLocation = [string]$package.InstallLocation
            }
        }
    } catch {
        $report.warnings += "Appx query failed for $pattern"
    }
}

$uninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($registryPath in $uninstallPaths) {
    try {
        foreach ($entry in @(Get-ItemProperty -Path $registryPath -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match '(?i)Claude|Kiro' })) {
            $report.uninstallEntries += [ordered]@{
                displayName = [string]$entry.DisplayName
                version = [string]$entry.DisplayVersion
                installLocation = [string]$entry.InstallLocation
                displayIcon = [string]$entry.DisplayIcon
            }
        }
    } catch {
        $report.warnings += "Uninstall registry query failed: $registryPath"
    }
}

try {
    foreach ($process in @(Get-CimInstance Win32_Process -ErrorAction Stop |
        Where-Object { $_.Name -match '(?i)^(claude|kirocrew|kiro)\.exe$' })) {
        $report.runningClientProcesses += [ordered]@{
            name = [string]$process.Name
            processId = [int]$process.ProcessId
            executablePath = [string]$process.ExecutablePath
        }
    }
} catch {
    $report.warnings += 'Could not read running process executable paths; rerun elevated if needed.'
}

$textExtensions = @('.ps1','.psm1','.psd1','.cmd','.bat','.vbs','.json','.txt','.ini','.cfg','.conf','.yaml','.yml','.xml','.cpp','.hpp','.h','.c','.md')
foreach ($file in $files) {
    if ($file.Extension.ToLowerInvariant() -notin $textExtensions -or $file.Length -gt 4MB) { continue }
    try {
        $lineNumber = 0
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            $lineNumber++
            $matchedRoot = $null
            if ($line.IndexOf($PreviousProjectRoot,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $matchedRoot = $PreviousProjectRoot
            } elseif ($line.IndexOf($ProjectRoot,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $matchedRoot = $ProjectRoot
            }
            if ($null -ne $matchedRoot) {
                $report.oldRootReferences += [ordered]@{
                    file = $file.FullName.Substring($ProjectRoot.Length + 1)
                    line = $lineNumber
                    matchedRoot = $matchedRoot
                }
            }
        }
    } catch {
        $report.warnings += "Could not scan text file: $($file.FullName.Substring($ProjectRoot.Length + 1))"
    }
}

[IO.File]::WriteAllText(
    $reportPath,
    ($report | ConvertTo-Json -Depth 12),
    [Text.UTF8Encoding]::new($false)
)
Write-Host ''
Write-Host '========== DIRECTORY MIGRATION INVENTORY =========='
Write-Host "Report: $reportPath"
Get-Content -LiteralPath $reportPath -Raw
Write-Host 'Read-only: no task, WFP, application, configuration, or production binary was changed.'
