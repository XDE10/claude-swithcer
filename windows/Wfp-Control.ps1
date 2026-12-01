#Requires -Version 5.1
# The ONLY script permitted to modify WFP. Requires elevation and explicit -Apply.
[CmdletBinding()]
param(
    [ValidateSet('Inspect','Lock','Open')][string]$Mode='Inspect',
    [switch]$Apply,
    [string]$Root='',
    [string]$ReadyFile='',
    [int]$ExpectedPid=0
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ([string]::IsNullOrWhiteSpace($Root)) {
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $Root = Join-Path $programFiles 'AI Switcher Lite'
}
$bin=Join-Path $Root 'bin'
# Read the pin beside the trusted script's build, never from an arbitrary -Root.
$helperPin=Join-Path (Split-Path -Parent $PSScriptRoot) 'bin\wfp_guard.sha256'

$manifests=@(
    @{exe=(Join-Path $bin 'wfp_guard.exe'); manifest=(Join-Path $Root 'private\claude-manifest.txt')}
)
function Run-Native([string]$Exe,[string[]]$Arguments){
    if(-not (Test-Path -LiteralPath $Exe -PathType Leaf)){throw 'WFP executable missing'}
    $file=[IO.Path]::GetFileName($Exe)
    $pinItem=Get-Item -LiteralPath $helperPin -Force
    if($pinItem -isnot [IO.FileInfo] -or ($pinItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'WFP helper pin must be a regular file'
    }
    $helperHash=[IO.File]::ReadAllText($helperPin).Trim()
    if($file -ne 'wfp_guard.exe' -or (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash -ne $helperHash){
        throw 'WFP binary hash mismatch'
    }
    $output=& $Exe @Arguments 2>&1
    if($LASTEXITCODE -ne 0){throw "WFP helper failed: $($Arguments[0])"}
    try{return ($output|Out-String|ConvertFrom-Json -ErrorAction Stop)}catch{throw 'WFP helper returned invalid JSON'}
}
function Count-Lines([string]$path){
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'Protected manifest missing'}
    $rows=New-Object 'System.Collections.Generic.List[string]'
    foreach($line0 in [IO.File]::ReadAllLines($path,[Text.Encoding]::UTF8)){
        $line=$line0
        if($line.Length -gt 0 -and $line[0] -eq [char]0xfeff){$line=$line.Substring(1)}
        if($line.Length -eq 0 -or $line[0] -eq '#'){continue}
        if($line.Length -lt 3 -or $line[0] -notin @('p','s') -or
           $line[1] -ne [char]9 -or $line.Substring(2).IndexOf([char]9) -ge 0 -or
           $line.IndexOf([char]0) -ge 0){throw 'Malformed manifest'}
        $value=$line.Substring(2)
        if([string]::IsNullOrWhiteSpace($value)){throw 'Empty manifest identity'}
        if($line[0] -eq 'p' -and -not [IO.Path]::IsPathRooted($value)){throw 'Manifest executable path must be absolute'}
        if($line[0] -eq 's'){
            try{[void][Security.Principal.SecurityIdentifier]::new($value)}
            catch{throw 'Malformed package SID in manifest'}
        }
        $rows.Add($line)
    }
    if($rows.Count -lt 1){throw 'No protected identities in manifest'}
    if($rows.Count -gt 512){throw 'Manifest identity limit exceeded'}
    return $rows.Count
}
function Verify-Locks {
    foreach($item in $manifests){
        $n=Count-Lines $item.manifest
        $st=Run-Native $item.exe @('status-lock')
        if($st.filters -ne ($n*2)){throw 'WFP persistent lock filter count mismatch'}
    }
}
function Has-Admin {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if($Mode -eq 'Inspect'){
    foreach($item in $manifests){
        $n=Count-Lines $item.manifest
        $base=Run-Native $item.exe @('status')
        $lock=Run-Native $item.exe @('status-lock')
        [pscustomobject]@{scope=[IO.Path]::GetFileName($item.exe);identities=$n;baseFilters=$base.filters;lockFilters=$lock.filters;locked=($lock.filters -eq $n*2)}
    }
    exit 0
}
if(-not $Apply){throw 'WFP mutation requires explicit -Apply'}
# Existing user tasks can silently reprogram the SAME legacy provider GUIDs.
# Mutation is forbidden until those tasks have been migrated and disabled.
$legacy=@('ClaudeNetworkGuard','ClaudeProcessExitEnforcer','ClaudeGuardFirewallRefresh','ClaudeIPv6BindingWatchdog','KiroNetworkProtection','ClaudeBodyguard','ClaudeGuardTray')
$enabled = @(Get-ScheduledTask -ErrorAction Stop |
    Where-Object { $_.TaskName -in $legacy -and $_.State -ne 'Disabled' })
if($enabled.Count){throw ('Legacy task still enabled: '+($enabled.TaskName -join ', '))}
if(-not (Has-Admin)){throw 'WFP mutation requires elevated PowerShell'}
if($Mode -eq 'Lock'){
    foreach($item in $manifests){
        $null=Count-Lines $item.manifest
        $st=Run-Native $item.exe @('lock',$item.manifest,'17891')
    }
    Verify-Locks
    exit 0
}
if($Mode -eq 'Open'){
    Verify-Locks
    if(-not $ReadyFile -or $ExpectedPid -le 0){throw 'Live gate identity required'}
    if(-not (Test-Path -LiteralPath $ReadyFile)){throw 'Gate readiness missing'}
    $s=Get-Content -LiteralPath $ReadyFile -Raw -Encoding UTF8|ConvertFrom-Json
    if([int]$s.pid -ne $ExpectedPid -or [int]$s.port -ne 17891 -or [math]::Abs(([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[double]$s.time)) -gt 180){throw 'Gate readiness invalid'}
    $proc=Get-Process -Id $ExpectedPid -ErrorAction Stop
    if($proc.HasExited){throw 'Gate process exited'}
    if([string]$s.executable -ne [string]$proc.Path){throw 'Gate executable identity mismatch'}
    $start=[DateTimeOffset]::new($proc.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds()/1000.0
    if([math]::Abs($start-[double]$s.startedAt) -gt 6){throw 'Gate creation time mismatch'}
    $listeners=@(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 17891 -State Listen -ErrorAction Stop)
    if($listeners.Count -ne 1 -or [int]$listeners[0].OwningProcess -ne $ExpectedPid){throw 'Gate does not own loopback socket'}
    try {
        # Base WFP rules installed BEFORE removing emergency locks.
        foreach($item in $manifests){
            $n=Count-Lines $item.manifest
            $st=Run-Native $item.exe @('install',$item.manifest,'17891')
            $base=Run-Native $item.exe @('status')
            if([int]$base.filters -lt ($n*2)){throw 'WFP base filter count incomplete'}
        }
        # The old filters are already present. Still no direct outbounds allowed.
        foreach($item in $manifests){$null=Run-Native $item.exe @('unlock')}
        # Verify lock is absent, and base remains populated.
        foreach($item in $manifests){
            $n=Count-Lines $item.manifest
            if((Run-Native $item.exe @('status-lock')).filters -ne 0){throw 'Could not fully remove emergency lock'}
            if((Run-Native $item.exe @('status')).filters -lt $n*2){throw 'Base filter disappeared'}
        }
        exit 0
    } catch {
        # Fail closed by reinstalling the emergency lock.
        $err=$_
        foreach($item in $manifests){try{$null=Run-Native $item.exe @('lock',$item.manifest,'17891')}catch{}}
        throw $err
    }
}
