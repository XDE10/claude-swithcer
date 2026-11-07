#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)] [string]$PackageZip,
    [string]$ProjectRoot = 'D:\AIS_Lite_Review\AI_Switcher_Lite_FlClashOnly',
    [string]$Repository = 'https://github.com/XDE10/claude-swithcer.git',
    [string]$Branch = 'native-hardening-2026-11-07'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = [IO.Path]::GetFullPath($ProjectRoot)
if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw "Project root missing: $root" }
$package = (Resolve-Path -LiteralPath $PackageZip -ErrorAction Stop).Path
if ($Repository -ne 'https://github.com/XDE10/claude-swithcer.git' -or
    $Branch -ne 'native-hardening-2026-11-07') { throw 'Refusing unapproved publication target.' }
$null = Get-Command git.exe -ErrorAction Stop
Add-Type -AssemblyName System.IO.Compression.FileSystem
$checkout = Join-Path $root ('runtime\github-publish-' + [guid]::NewGuid().ToString('N'))
$reportDir = Join-Path $root 'reports\github-publish'
New-Item -ItemType Directory -Path $checkout,$reportDir -Force | Out-Null
$reportPath = Join-Path $reportDir ('github-publish-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
$report = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    repository = $Repository
    branch = $Branch
    package = [IO.Path]::GetFileName($package)
    packageSha256 = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
    filesVerified = 0
    commit = $null
    result = 'FAILED'
    error = $null
}
try {
    $archive = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        $manifestEntry = $archive.GetEntry('SOURCE_MANIFEST.json')
        if (-not $manifestEntry) { throw 'SOURCE_MANIFEST.json missing.' }
        $reader = [IO.StreamReader]::new($manifestEntry.Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        $items = @($manifest.files)
        if ($items.Count -lt 1) { throw 'Source manifest is empty.' }
        $declared = @($items | ForEach-Object { [string]$_.path })
        $actual = @($archive.Entries | Where-Object { -not $_.FullName.EndsWith('/') -and $_.FullName -ne 'SOURCE_MANIFEST.json' } | ForEach-Object { $_.FullName })
        if ($actual.Count -ne $declared.Count -or
            @($actual | Sort-Object -Unique).Count -ne $actual.Count -or
            @($declared | Sort-Object -Unique).Count -ne $declared.Count) {
            throw 'Archive/manifest file counts or duplicate paths invalid.'
        }
        foreach ($entryPath in $actual) { if ($declared -cnotcontains $entryPath) { throw "Unmanifested archive entry: $entryPath" } }
        foreach ($item in $items) {
            $relative = [string]$item.path
            if ($relative -notmatch '^[A-Za-z0-9_.-][A-Za-z0-9_./-]*$' -or
                $relative -match '(^|/)\.\.?(\/|$)' -or
                $relative -match '(^|/)(private|runtime|logs|reports|backups|\.git|\.pytest_cache)(/|$)' -or
                $relative -match '(?i)\.(exe|dll|pyc|pdb|key|pem|secret)$') {
                throw "Forbidden package path: $relative"
            }
            $entry = $archive.GetEntry($relative)
            if (-not $entry) { throw "Missing archive entry: $relative" }
            # Verify ZIP contents before making any git changes.
            $ms = [IO.MemoryStream]::new()
            $stream = $entry.Open()
            try { $stream.CopyTo($ms) } finally { $stream.Dispose() }
            try {
                $data = $ms.ToArray()
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($data)).Replace('-','').ToLowerInvariant() }
                finally { $sha.Dispose() }
                if ($data.LongLength -ne [long]$item.size -or $hash -ne ([string]$item.sha256).ToLowerInvariant()) {
                    throw "Package hash mismatch: $relative"
                }
            } finally { $ms.Dispose() }
            $report.filesVerified++
        }

        # This checkout is separate from the running project. The private/ directory
        # is never read, copied, staged or uploaded.
        $parent = Split-Path -Parent $checkout
        Remove-Item -LiteralPath $checkout -Recurse -Force
        & git.exe clone --quiet --single-branch --branch $Branch -- $Repository $checkout
        if ($LASTEXITCODE -ne 0) { throw 'GitHub clone/authentication failed; nothing was pushed.' }
        foreach ($item in $items) {
            $relative = [string]$item.path
            $entry = $archive.GetEntry($relative)
            $target = Join-Path $checkout $relative.Replace('/','\')
            New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
            $input = $entry.Open()
            $output = [IO.File]::Create($target)
            try { $input.CopyTo($output) } finally { $output.Dispose(); $input.Dispose() }
        }
        # The source manifest itself is safe metadata and must be versioned too.
        $input = $manifestEntry.Open()
        $output = [IO.File]::Create((Join-Path $checkout 'SOURCE_MANIFEST.json'))
        try { $input.CopyTo($output) } finally { $output.Dispose(); $input.Dispose() }
        & git.exe -C $checkout add --all
        if ($LASTEXITCODE -ne 0) { throw 'Git staging failed.' }
        $staged = @(& git.exe -C $checkout diff --cached --name-only)
        if ($LASTEXITCODE -ne 0) { throw 'Could not inspect staged files.' }
        foreach ($path in $staged) {
            if ($declared -cnotcontains $path -and $path -cne 'SOURCE_MANIFEST.json') { throw "Refusing unexpected staged path: $path" }
        }
        if ($staged.Count -eq 0) {
            $report.result = 'UNCHANGED'
        } else {
            & git.exe -C $checkout commit -m 'feat: publish reviewed native Lite source and acceptance tests'
            if ($LASTEXITCODE -ne 0) { throw 'Git commit failed; confirm git user.name and user.email.' }
            & git.exe -C $checkout push origin "HEAD:$Branch"
            if ($LASTEXITCODE -ne 0) { throw 'GitHub push failed. No force push attempted.' }
            $report.commit = (& git.exe -C $checkout rev-parse HEAD).Trim()
            $report.result = 'PUSHED'
        }
    } finally { $archive.Dispose() }
} catch {
    $report.error = $_.Exception.Message
    throw
} finally {
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
    Write-Host "GitHub publication report: $reportPath"
    Get-Content -LiteralPath $reportPath -Raw | Write-Host
    if ($report.result -eq 'PUSHED' -or $report.result -eq 'UNCHANGED') {
        Remove-Item -LiteralPath $checkout -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "On failure, isolated checkout remains under: $checkout"
    }
}
