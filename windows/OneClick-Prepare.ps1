#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ProjectRoot = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly',
    [ValidateRange(30,600)][int]$BaselineSeconds = 60,
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$root = [IO.Path]::GetFullPath($ProjectRoot)
if ($root.TrimEnd('\') -eq $repoRoot.TrimEnd('\')) {
    throw 'The GitHub checkout must be separate from the installed project directory.'
}
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "Installed Lite project not found: $root"
}
$git = Get-Command git.exe -ErrorAction Stop
$branch = (& $git.Source -C $repoRoot branch --show-current).Trim()
if ($LASTEXITCODE -ne 0 -or $branch -ne 'native-hardening-2026-11-07') {
    throw 'Run this script from the reviewed native-hardening-2026-11-07 GitHub branch.'
}
$gitStatus = @(& $git.Source -C $repoRoot status --porcelain)
if ($LASTEXITCODE -ne 0 -or $gitStatus.Count -ne 0) {
    throw 'The GitHub checkout contains uncommitted changes. Refusing an ambiguous source baseline.'
}
if (Test-Path -LiteralPath (Join-Path $root '.git')) {
    $dirty = @(& $git.Source -C $root status --porcelain --untracked-files=no)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) {
        throw 'The installed project has uncommitted tracked changes. Back up or commit those first; source has not been overwritten.'
    }
}
$reportDir = Join-Path $root 'reports\github-once'
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportPath = Join-Path $reportDir "github-once-$stamp.json"
$stage = Join-Path $root ("runtime\github-once-$stamp-" + [guid]::NewGuid().ToString('N'))
$archivePath = Join-Path $stage 'reviewed-source.zip'
function Get-ReviewedSourceBytes([string]$RelativePath) {
    # Read the immutable Git object directly. Never read the Windows worktree here:
    # core.autocrlf, .gitattributes, filters, and checkout history cannot alter blob bytes.
    $gitPath = $RelativePath.Replace('\','/')
    $blobSpec = "HEAD:$gitPath"
    $blobSha = (& $git.Source -C $repoRoot rev-parse --verify $blobSpec 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $blobSha -notmatch '^[0-9a-f]{40}$report = [ordered]@{
    timeUtc = (Get-Date).ToUniversalTime().ToString('o')
    repoCommit = (& $git.Source -C $repoRoot rev-parse HEAD).Trim()
    repoPath = $repoRoot
    installedProject = $root
    sourceHashChecks = 0
    baselineMeasurement = 'NOT_MEASURED'
    protectedTasksStarted = @()
    baselineSessionReady = $false
    sourceApplied = $false
    nativeBuild = 'NOT_RUN'
    productionBinaryReplaced = $false
    firewallChanged = $false
    fullWindowsAcceptance = 'NOT_RUN'
    dnsAndIpv6Capture = 'NOT_RUN'
    result = 'FAILED'
    error = $null
}
try {
    $manifestPath = Join-Path $repoRoot 'SOURCE_MANIFEST.json'
    [byte[]]$manifestBytes = Get-ReviewedSourceBytes 'SOURCE_MANIFEST.json'
    $manifestText = [Text.Encoding]::UTF8.GetString($manifestBytes)
    $manifest = $manifestText | ConvertFrom-Json
    $items = @($manifest.files)
    $reviewedSourceBytes = @{}
    if ($items.Count -lt 40) { throw 'Reviewed source manifest unexpectedly incomplete.' }
    foreach ($item in $items) {
        $relative = [string]$item.path
        if ($relative -notmatch '^[\p{L}\p{N}_./-]+$' -or
            $relative -match '(^|/)\.\.?(\/|$)' -or
            $relative -match '(^|/)(private|runtime|logs|reports|backups|\.git)(/|$)' -or
            $relative -match '(?i)\.(exe|dll|pyc|pdb|key|pem|secret)$') {
            throw "Forbidden manifest path: $relative"
        }
        # Resolve and verify the committed Git blob, not the checked-out file.
        # This makes the manifest independent of local CRLF/LF conversion.
        [byte[]]$sourceBytes = Get-ReviewedSourceBytes $relative
        $reviewedSourceBytes[$relative] = $sourceBytes
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash($sourceBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
        if ($sourceBytes.Length -ne [long]$item.size -or $hash -ne ([string]$item.sha256).ToLowerInvariant()) {
            throw "Reviewed source SHA-256 mismatch: $relative (expected $($item.size)/$($item.sha256), actual $($sourceBytes.Length)/$hash)"
        }
        $report.sourceHashChecks++
    }
    Write-Host "Verified $($report.sourceHashChecks) reviewed source files and their SHA-256 hashes."

    # A comparable baseline is mandatory: never prepare a candidate without
    # measuring the currently installed Lite under simultaneous Claude + Kiro use.
    # Establish the old-version baseline through the EXISTING protected scheduled tasks.
    # Never kill or take over an already-open client that is not owned by the Lite manager.
    $claude = @(Get-Process -Name Claude -ErrorAction SilentlyContinue)
    $kiro = @(Get-Process -Name KiroCrew -ErrorAction SilentlyContinue)
    $manager = @(Get-Process -Name AISLiteNative -ErrorAction SilentlyContinue)
    $watchdog = @(Get-Process -Name AISLiteWatchdog -ErrorAction SilentlyContinue)

    if ($manager.Count -eq 0 -and ($claude.Count -gt 0 -or $kiro.Count -gt 0)) {
        throw 'Claude or Kiro is already open without the native Lite manager. Save work, close BOTH apps, then rerun. The updater will launch them through the protected scheduled tasks; it will not kill an unprotected app.'
    }

    $tasksToStart = @()
    if ($manager.Count -eq 0 -or $claude.Count -eq 0) { $tasksToStart += 'Claude' }
    if ($manager.Count -eq 0 -or $kiro.Count -eq 0) { $tasksToStart += 'Kiro' }

    foreach ($client in $tasksToStart) {
        $taskName = "AISLite-Protected-$client"
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($null -eq $task -or [string]$task.State -eq 'Disabled') {
            throw "Required protected scheduled task is missing or disabled: \$taskName. No source has been changed."
        }
        $expectedHost = [IO.Path]::GetFullPath((Join-Path $root 'windows\Lite-Hidden-TaskHost.vbs'))
        $actionText = (@($task.Actions | ForEach-Object {
            ([string]$_.Execute + ' ' + [string]$_.Arguments)
        }) -join ' ')
        if ($actionText.IndexOf($expectedHost, [StringComparison]::OrdinalIgnoreCase) -lt 0 -or
            $actionText.IndexOf($client, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw "Protected task does not target this installed project/client: \$taskName. No source has been changed."
        }
        $taskName = "\$taskName"
        & "$env:SystemRoot\System32\schtasks.exe" /Query /TN $taskName 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Required protected scheduled task is missing or unreadable: $taskName. No source has been changed."
        }
        & "$env:SystemRoot\System32\schtasks.exe" /Run /TN $taskName 2>&1 | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Could not start protected scheduled task: $taskName. No source has been changed."
        }
        $report.protectedTasksStarted += $taskName
        Write-Host "Started existing protected task: $taskName"
    }

    # Wait for the manager, independent watchdog, and BOTH actual client processes.
    $startupWait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $claude = @(Get-Process -Name Claude -ErrorAction SilentlyContinue)
        $kiro = @(Get-Process -Name KiroCrew -ErrorAction SilentlyContinue)
        $manager = @(Get-Process -Name AISLiteNative -ErrorAction SilentlyContinue)
        $watchdog = @(Get-Process -Name AISLiteWatchdog -ErrorAction SilentlyContinue)
        if ($claude.Count -gt 0 -and $kiro.Count -gt 0 -and
            $manager.Count -gt 0 -and $watchdog.Count -gt 0) { break }
        Start-Sleep -Milliseconds 500
    } while ($startupWait.Elapsed.TotalSeconds -lt 60)
    $startupWait.Stop()

    if ($claude.Count -eq 0 -or $kiro.Count -eq 0 -or
        $manager.Count -eq 0 -or $watchdog.Count -eq 0) {
        throw ("Protected session did not become ready within 60 seconds. " +
            "Claude=$($claude.Count), KiroCrew=$($kiro.Count), " +
            "AISLiteNative=$($manager.Count), AISLiteWatchdog=$($watchdog.Count). " +
            "No source has been changed. Inspect the installed task actions and logs/native-lite.log.")
    }
    $report.baselineSessionReady = $true
    Write-Host 'Protected baseline session ready: Claude + Kiro + AISLiteNative + AISLiteWatchdog.'
    Write-Host "Sampling the CURRENT installed version for $BaselineSeconds seconds before changing any source."
    $baselineStartedAt = Get-Date
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'windows\Measure-LiteMemory.ps1') -Label baseline -Seconds $BaselineSeconds -ReportRoot $root
    $baselineFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'reports\memory') -Filter 'baseline-*.json' -File |
        Where-Object { $_.LastWriteTime -ge $baselineStartedAt } | Sort-Object LastWriteTime -Descending)
    if ($baselineFiles.Count -eq 0) { throw 'This run produced no fresh baseline JSON. A stale earlier report will not be reused; no source has been changed.' }
    $baselineData = Get-Content -LiteralPath $baselineFiles[0].FullName -Raw | ConvertFrom-Json
    if ($baselineData.result -notin @('SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE','OVER_LIMIT_OR_CONSERVATIVE_BOUND') -or
        $null -eq $baselineData.gateFigureBytes -or [long]$baselineData.gateFigureBytes -le 0) {
        throw "Current Lite memory baseline is inconclusive ($($baselineData.result)). No source has been changed."
    }
    $report.baselineMeasurement = 'RECORDED'
    $report.baselineReport = $baselineFiles[0].FullName
    $report.baselineGateFigureBytes = [long]$baselineData.gateFigureBytes
    Write-Host "Baseline captured: $($report.baselineGateFigureBytes) bytes. Candidate must be below 20,000,000 bytes and no higher than this baseline."
    if (@(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Host 'Save your work and close BOTH Claude and Kiro before continuing. The installed EXE will NOT be replaced.'
        [void](Read-Host 'Press Enter after closing both applications')
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (@(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0) {
            if ($deadline.Elapsed.TotalSeconds -gt 90) { throw 'Applications or Lite native processes did not exit. No source changed.' }
            Start-Sleep -Milliseconds 500
        }
    }

    # Build an internal, short-lived archive from the GitHub checkout. The user does
    # NOT download a ZIP. The existing transactional source-updater validates the ZIP.
    $packageRoot = Join-Path $stage 'payload'
    New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
    foreach ($item in $items) {
        $relative = [string]$item.path
        $dest = Join-Path $packageRoot ($relative.Replace('/','\'))
        New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
        [byte[]]$sourceBytes = $reviewedSourceBytes[$relative]
        [IO.File]::WriteAllBytes($dest, $sourceBytes)
    }
    [IO.File]::WriteAllBytes((Join-Path $packageRoot 'SOURCE_MANIFEST.json'), $manifestBytes)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($packageRoot, $archivePath, [IO.Compression.CompressionLevel]::Optimal, $false)
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'Apply-NativeHardening.ps1') -PackageZip $archivePath -ProjectRoot $root
    if ($LASTEXITCODE -ne 0) { throw 'The transactional source update failed; inspect reports/source-apply.' }
    $report.sourceApplied = $true
    Write-Host 'Reviewed sources updated. Original binaries and WFP rules have not been touched.'
    if (-not $SkipBuild) {
        if (-not (Get-Command g++.exe -ErrorAction SilentlyContinue)) {
            $report.nativeBuild = 'TOOLCHAIN_MISSING'
            throw 'MinGW-w64 g++.exe is not on PATH. Source updated, but no candidate executable was built.'
        }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'windows\Build-Native.ps1')
        if ($LASTEXITCODE -ne 0) {
            $report.nativeBuild = 'FAILED'
            throw 'Native candidate build failed. The installed program was not replaced.'
        }
        $report.nativeBuild = 'CANDIDATES_STAGED_NOT_INSTALLED'
    }
    $report.result = 'SOURCE_UPDATED_NO_PRODUCTION_REPLACEMENT'
    Write-Host 'Completed safe GitHub source update and candidate build. Existing native binaries remain installed.'
} catch {
    $report.error = $_.Exception.Message
    Write-Host ('STOP: ' + $report.error) -ForegroundColor Red
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Force -Recurse -ErrorAction SilentlyContinue }
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    Write-Host "Result report: $reportPath"
    Write-Host "Status: $($report.result)"
    Write-Host 'No installed EXE or WFP rule was changed by this launcher.'
}
if ($report.result -ne 'SOURCE_UPDATED_NO_PRODUCTION_REPLACEMENT') { exit 1 }
exit 0
) {
        throw "Cannot resolve reviewed Git blob for: $RelativePath"
    }

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $git.Source
    $startInfo.Arguments = '-C "' + $repoRoot + '" cat-file blob ' + $blobSha
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.CreateNoWindow = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $memoryStream = New-Object System.IO.MemoryStream
    try {
        if (-not $process.Start()) { throw "Could not start git cat-file for: $RelativePath" }
        # BaseStream copies raw bytes; StandardOutput.ReadToEnd would decode/re-encode text.
        $process.StandardOutput.BaseStream.CopyTo($memoryStream)
        $stderr = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {
            throw "git cat-file failed for $RelativePath : $stderr"
        }
        return ,($memoryStream.ToArray())
    } finally {
        $memoryStream.Dispose()
        $process.Dispose()
    }
}

$report = [ordered]@{
    timeUtc = (Get-Date).ToUniversalTime().ToString('o')
    repoCommit = (& $git.Source -C $repoRoot rev-parse HEAD).Trim()
    repoPath = $repoRoot
    installedProject = $root
    sourceHashChecks = 0
    baselineMeasurement = 'NOT_MEASURED'
    sourceApplied = $false
    nativeBuild = 'NOT_RUN'
    productionBinaryReplaced = $false
    firewallChanged = $false
    fullWindowsAcceptance = 'NOT_RUN'
    dnsAndIpv6Capture = 'NOT_RUN'
    result = 'FAILED'
    error = $null
}
try {
    $manifestPath = Join-Path $repoRoot 'SOURCE_MANIFEST.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $items = @($manifest.files)
    if ($items.Count -lt 40) { throw 'Reviewed source manifest unexpectedly incomplete.' }
    foreach ($item in $items) {
        $relative = [string]$item.path
        if ($relative -notmatch '^[\p{L}\p{N}_./-]+$' -or
            $relative -match '(^|/)\.\.?(\/|$)' -or
            $relative -match '(^|/)(private|runtime|logs|reports|backups|\.git)(/|$)' -or
            $relative -match '(?i)\.(exe|dll|pyc|pdb|key|pem|secret)$') {
            throw "Forbidden manifest path: $relative"
        }
        $source = Join-Path $repoRoot ($relative.Replace('/','\'))
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Source file missing: $relative" }
        # Verify the exact bytes recorded by SOURCE_MANIFEST.json.
        # The repository .gitattributes rule '* -text' disables EOL conversion,
        # including when a user's global core.autocrlf setting is true.
        [byte[]]$sourceBytes = Get-ReviewedSourceBytes $source
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash($sourceBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
        if ($sourceBytes.Length -ne [long]$item.size -or $hash -ne ([string]$item.sha256).ToLowerInvariant()) {
            throw "Reviewed source SHA-256 mismatch: $relative (expected $($item.size)/$($item.sha256), actual $($sourceBytes.Length)/$hash)"
        }
        $report.sourceHashChecks++
    }
    Write-Host "Verified $($report.sourceHashChecks) reviewed source files and their SHA-256 hashes."

    # A comparable baseline is mandatory: never prepare a candidate without
    # measuring the currently installed Lite under simultaneous Claude + Kiro use.
    $claude = @(Get-Process Claude -ErrorAction SilentlyContinue)
    $kiro = @(Get-Process KiroCrew -ErrorAction SilentlyContinue)
    $manager = @(Get-Process AISLiteNative -ErrorAction SilentlyContinue)
    if ($claude.Count -eq 0 -or $kiro.Count -eq 0 -or $manager.Count -eq 0) {
        throw 'Before running this one-click update, start the CURRENT Lite and open both Claude and Kiro. No source has been changed.'
    }
    Write-Host "Sampling the CURRENT installed version for $BaselineSeconds seconds before changing any source."
    $baselineStartedAt = Get-Date
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'windows\Measure-LiteMemory.ps1') -Label baseline -Seconds $BaselineSeconds -ReportRoot $root
    $baselineFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'reports\memory') -Filter 'baseline-*.json' -File |
        Where-Object { $_.LastWriteTime -ge $baselineStartedAt } | Sort-Object LastWriteTime -Descending)
    if ($baselineFiles.Count -eq 0) { throw 'This run produced no fresh baseline JSON. A stale earlier report will not be reused; no source has been changed.' }
    $baselineData = Get-Content -LiteralPath $baselineFiles[0].FullName -Raw | ConvertFrom-Json
    if ($baselineData.result -notin @('SAMPLED_BELOW_LIMIT_NOT_FULL_ACCEPTANCE','OVER_LIMIT_OR_CONSERVATIVE_BOUND') -or
        $null -eq $baselineData.gateFigureBytes -or [long]$baselineData.gateFigureBytes -le 0) {
        throw "Current Lite memory baseline is inconclusive ($($baselineData.result)). No source has been changed."
    }
    $report.baselineMeasurement = 'RECORDED'
    $report.baselineReport = $baselineFiles[0].FullName
    $report.baselineGateFigureBytes = [long]$baselineData.gateFigureBytes
    Write-Host "Baseline captured: $($report.baselineGateFigureBytes) bytes. Candidate must be below 20,000,000 bytes and no higher than this baseline."
    if (@(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Host 'Save your work and close BOTH Claude and Kiro before continuing. The installed EXE will NOT be replaced.'
        [void](Read-Host 'Press Enter after closing both applications')
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (@(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0) {
            if ($deadline.Elapsed.TotalSeconds -gt 90) { throw 'Applications or Lite native processes did not exit. No source changed.' }
            Start-Sleep -Milliseconds 500
        }
    }

    # Build an internal, short-lived archive from the GitHub checkout. The user does
    # NOT download a ZIP. The existing transactional source-updater validates the ZIP.
    $packageRoot = Join-Path $stage 'payload'
    New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
    foreach ($item in $items) {
        $relative = [string]$item.path
        $source = Join-Path $repoRoot ($relative.Replace('/','\'))
        $dest = Join-Path $packageRoot ($relative.Replace('/','\'))
        New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
        [byte[]]$sourceBytes = Get-ReviewedSourceBytes $source
        [IO.File]::WriteAllBytes($dest, $sourceBytes)
    }
    Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $packageRoot 'SOURCE_MANIFEST.json')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($packageRoot, $archivePath, [IO.Compression.CompressionLevel]::Optimal, $false)
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'Apply-NativeHardening.ps1') -PackageZip $archivePath -ProjectRoot $root
    if ($LASTEXITCODE -ne 0) { throw 'The transactional source update failed; inspect reports/source-apply.' }
    $report.sourceApplied = $true
    Write-Host 'Reviewed sources updated. Original binaries and WFP rules have not been touched.'
    if (-not $SkipBuild) {
        if (-not (Get-Command g++.exe -ErrorAction SilentlyContinue)) {
            $report.nativeBuild = 'TOOLCHAIN_MISSING'
            throw 'MinGW-w64 g++.exe is not on PATH. Source updated, but no candidate executable was built.'
        }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'windows\Build-Native.ps1')
        if ($LASTEXITCODE -ne 0) {
            $report.nativeBuild = 'FAILED'
            throw 'Native candidate build failed. The installed program was not replaced.'
        }
        $report.nativeBuild = 'CANDIDATES_STAGED_NOT_INSTALLED'
    }
    $report.result = 'SOURCE_UPDATED_NO_PRODUCTION_REPLACEMENT'
    Write-Host 'Completed safe GitHub source update and candidate build. Existing native binaries remain installed.'
} catch {
    $report.error = $_.Exception.Message
    Write-Host ('STOP: ' + $report.error) -ForegroundColor Red
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Force -Recurse -ErrorAction SilentlyContinue }
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    Write-Host "Result report: $reportPath"
    Write-Host "Status: $($report.result)"
    Write-Host 'No installed EXE or WFP rule was changed by this launcher.'
}
if ($report.result -ne 'SOURCE_UPDATED_NO_PRODUCTION_REPLACEMENT') { exit 1 }
exit 0
