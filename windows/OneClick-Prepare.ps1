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
function Get-CanonicalUtf8Bytes([string]$Path) {
    $rawBytes = [IO.File]::ReadAllBytes($Path)
    $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
    try {
        $sourceText = $strictUtf8.GetString($rawBytes)
    } catch {
        throw "Reviewed source is not valid UTF-8: $Path"
    }
    # Use literal CR/LF strings here; PowerShell backticks are string escapes, not regex escapes.
    $canonicalText = $sourceText.Replace("`r`n", "`n").Replace("`r", "`n")
    return ,([Text.UTF8Encoding]::new($false).GetBytes($canonicalText))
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
        # Git for Windows may check text files out as CRLF when core.autocrlf=true.
        # The reviewed manifest is canonical UTF-8/LF, so normalize line endings
        # before checking byte length and SHA-256. This preserves content integrity
        # while avoiding false failures caused solely by the local Git setting.
        [byte[]]$canonicalBytes = Get-CanonicalUtf8Bytes $source
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash($canonicalBytes)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
        if ($canonicalBytes.Length -ne [long]$item.size -or $hash -ne ([string]$item.sha256).ToLowerInvariant()) {
            throw "Reviewed source SHA-256 mismatch after canonical LF normalization: $relative"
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
        [byte[]]$canonicalBytes = Get-CanonicalUtf8Bytes $source
        [IO.File]::WriteAllBytes($dest, $canonicalBytes)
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
