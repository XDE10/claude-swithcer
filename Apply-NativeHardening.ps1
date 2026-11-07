#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateScript({Test-Path -LiteralPath $_ -PathType Leaf})]
    [string]$PackageZip,
    [string]$ProjectRoot = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly'
)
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

function Convert-ZipEntryPath {
    param([Parameter(Mandatory=$true)][string]$EntryPath)
    # ZIP names may use either separator. Normalize the single backslash char.
    return $EntryPath.Replace([char]92, [char]47)
}


$root = [IO.Path]::GetFullPath($ProjectRoot)
$zipPath = (Resolve-Path -LiteralPath $PackageZip).Path
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "Project root does not exist: $root"
}
$activeLite = @(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue)
if ($activeLite.Count -gt 0) {
    throw 'Close Claude/Kiro and stop the current Lite session before applying source changes.'
}

# Verify the active scheduled-task entry point before quarantining any legacy launcher.
foreach ($client in @('Claude','Kiro')) {
    $task = Get-ScheduledTask -TaskName "AISLite-Protected-$client" -ErrorAction SilentlyContinue
    if (-not $task -or $task.State -eq 'Disabled') {
        throw "Native protected task missing or disabled: AISLite-Protected-$client"
    }
    $matchingActions = @($task.Actions | Where-Object {
        $actionText = Get-ScheduledTaskActionText -Action $_
        $actionText -match 'Lite-Hidden-TaskHost\.vbs' -and
            $actionText -match [regex]::Escape($client)
    })
    if ($matchingActions.Count -ne 1) {
        throw "Task AISLite-Protected-$client does not target the native VBS host. No files changed."
    }
}
$legacyPattern = '(?i)(Start-Lite\.ps1|Lite-Task-Runner\.ps1|Lite-Hidden-TaskHost\.rollback\.vbs)'
$legacyTaskRefs = @(Get-ScheduledTask | Where-Object {
    if ([string]$_.State -eq 'Disabled') { return $false }
    @($_.Actions | Where-Object {
        (Get-ScheduledTaskActionText -Action $_) -match $legacyPattern
    }).Count -gt 0
})
if ($legacyTaskRefs.Count -gt 0) {
    $names = ($legacyTaskRefs | ForEach-Object { $_.TaskName }) -join ', '
    throw "Enabled scheduled tasks still reference legacy launchers: $names. No files changed."
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$stage = Join-Path $root ('runtime\source-stage-' + [guid]::NewGuid().ToString('N'))
$backup = Join-Path $root ('backups\native-source-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$reportDir = Join-Path $root 'reports\source-apply'
New-Item -ItemType Directory -Path $stage,$backup,$reportDir -Force | Out-Null
$report = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    projectRoot = $root
    package = [IO.Path]::GetFileName($zipPath)
    packageSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    backupRoot = $backup
    filesVerified = 0
    filesInstalled = 0
    legacyFilesQuarantined = @()
    binariesReplaced = $false
    wfpChanged = $false
    result = 'FAILED'
    error = $null
}
$changed = New-Object System.Collections.Generic.List[string]
$created = New-Object System.Collections.Generic.List[string]
$quarantined = New-Object System.Collections.Generic.List[string]
try {
    $archive = $null
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $manifestEntry = $archive.GetEntry('SOURCE_MANIFEST.json')
        if (-not $manifestEntry) { throw 'SOURCE_MANIFEST.json missing.' }
        $reader = New-Object IO.StreamReader($manifestEntry.Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        if (-not $manifest.files -or @($manifest.files).Count -lt 1) { throw 'Source manifest contains no files.' }
        $declared = @($manifest.files | ForEach-Object { [string]$_.path })
        $archivePayload = @(
            foreach ($zipEntry in $archive.Entries) {
                $normalizedPath = Convert-ZipEntryPath -EntryPath ([string]$zipEntry.FullName)
                if ($normalizedPath -ne 'SOURCE_MANIFEST.json' -and -not $normalizedPath.EndsWith('/')) {
                    $normalizedPath
                }
            }
        )
        if ($archivePayload.Count -ne $declared.Count) { throw 'Archive and source manifest entry counts differ.' }
        if (@($archivePayload | Sort-Object -Unique).Count -ne $archivePayload.Count -or
            @($declared | Sort-Object -Unique).Count -ne $declared.Count) {
            throw 'Duplicate archive or manifest paths are not allowed.'
        }
        foreach ($archivePath in $archivePayload) {
            if ($declared -notcontains $archivePath) { throw "Unmanifested archive entry: $archivePath" }
        }

        foreach ($entry in $archive.Entries) {
            $name = Convert-ZipEntryPath -EntryPath ([string]$entry.FullName)
            if ($name.EndsWith('/')) { continue }
            if ([IO.Path]::IsPathRooted($name) -or $name -match '(^|/)\.\.(/|$)' -or $name -match '^[A-Za-z]:') {
                throw "Unsafe archive path rejected: $name"
            }
            if ($name -match '^(private|runtime|logs|reports)/' -or $name -match '\.(exe|dll|pyc|pdb)$') {
                throw "Forbidden private/runtime/binary entry rejected: $name"
            }
            $dest = Join-Path $stage ($name.Replace('/','\'))
            $parent = Split-Path -Parent $dest
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
            $input = $entry.Open()
            $output = [IO.File]::Create($dest)
            try { $input.CopyTo($output) } finally { $output.Dispose(); $input.Dispose() }
        }

        foreach ($item in $manifest.files) {
            $relative = [string]$item.path
            if ([IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[/\\])\.\.([/\\]|$)' -or $relative -match '^[A-Za-z]:') {
                throw "Unsafe manifest path rejected: $relative"
            }
            $staged = Join-Path $stage ($relative.Replace('/','\'))
            if (-not (Test-Path -LiteralPath $staged -PathType Leaf)) { throw "Manifest file missing: $relative" }
            $actualItem = Get-Item -LiteralPath $staged
            $actual = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualItem.Length -ne [long]$item.size -or $actual -ne ([string]$item.sha256).ToLowerInvariant()) {
                throw "Size/SHA-256 mismatch: $relative"
            }
            $report.filesVerified++
        }
    } finally {
        if ($archive) { $archive.Dispose() }
    }

    # Back up and quarantine obsolete active-path launchers. Keep the legacy test fixture
    # in legacy/ untouched; it is not an active entry point.
    $obsolete = @(
        'Start-Lite.ps1','Lite-Task-Runner.ps1','Lite-Hidden-TaskHost.rollback.vbs',
        'Initialize-Lite.ps1','Configure-Lite.ps1','Inspect-Lite.ps1',
        'Test-SessionReadiness.ps1','Test-Windows.ps1','Prepare-Listener.ps1','Update-PrivateConfig.ps1'
    )
    $quarantineRoot = Join-Path $backup 'legacy-windows'
    foreach ($name in $obsolete) {
        $old = Join-Path $root ('windows\' + $name)
        if (Test-Path -LiteralPath $old -PathType Leaf) {
            $saved = Join-Path $quarantineRoot $name
            New-Item -ItemType Directory -Path $quarantineRoot -Force | Out-Null
            Copy-Item -LiteralPath $old -Destination $saved
            Remove-Item -LiteralPath $old -Force
            $quarantined.Add($old)
            $report.legacyFilesQuarantined += $name
        }
    }

    foreach ($item in $manifest.files) {
        $relative = [string]$item.path
        $source = Join-Path $stage ($relative.Replace('/','\'))
        $target = Join-Path $root ($relative.Replace('/','\'))
        $parent = Split-Path -Parent $target
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        if (Test-Path -LiteralPath $target -PathType Leaf) {
            $saved = Join-Path $backup ($relative.Replace('/','\'))
            New-Item -ItemType Directory -Path (Split-Path -Parent $saved) -Force | Out-Null
            Copy-Item -LiteralPath $target -Destination $saved -Force
        } else {
            $created.Add($relative)
        }
        $changed.Add($relative)
        Copy-Item -LiteralPath $source -Destination $target -Force
        $installedHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($installedHash -ne ([string]$item.sha256).ToLowerInvariant()) { throw "Post-copy SHA-256 mismatch: $relative" }
        $report.filesInstalled++
    }
    $report.result = 'SOURCE_UPDATED_NO_BINARY_REPLACEMENT'
} catch {
    $report.error = $_.Exception.Message
    # Restore overwritten files and put quarantined legacy files back on any partial apply.
    foreach ($relative in $changed) {
        $saved = Join-Path $backup ($relative.Replace('/','\'))
        $target = Join-Path $root ($relative.Replace('/','\'))
        if (Test-Path -LiteralPath $saved -PathType Leaf) {
            Copy-Item -LiteralPath $saved -Destination $target -Force
        } elseif ($created.Contains($relative) -and (Test-Path -LiteralPath $target -PathType Leaf)) {
            Remove-Item -LiteralPath $target -Force
        }
    }
    foreach ($old in $quarantined) {
        $name = Split-Path -Leaf $old
        $saved = Join-Path (Join-Path $backup 'legacy-windows') $name
        if (Test-Path -LiteralPath $saved -PathType Leaf) {
            Copy-Item -LiteralPath $saved -Destination $old -Force
        }
    }
    throw
} finally {
    $path = Join-Path $reportDir ('source-apply-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
    [IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    Write-Host "Source apply report: $path"
    Get-Content -LiteralPath $path -Raw | Write-Host
    Write-Host 'No EXE was replaced and no WFP rule was modified.'
}
if ($report.result -ne 'SOURCE_UPDATED_NO_BINARY_REPLACEMENT') { exit 1 }
Write-Host "Source updated. Backups retained at: $backup"
