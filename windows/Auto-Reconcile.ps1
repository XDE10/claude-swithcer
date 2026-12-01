#Requires -Version 5.1
# Short-lived, fail-closed native-task startup reconciler. Never unlock WFP or start apps.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Claude')][string]$Client)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Task Scheduler can supply user environment variables. Load only inbox modules.
$env:PSModulePath = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules')
$root=Split-Path -Parent $PSScriptRoot
$dir=Join-Path $root 'reports\auto-update'
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$log=Join-Path $dir "reconcile-$stamp.json"
$summary=Join-Path $dir 'latest.txt'
$report=[ordered]@{time=(Get-Date).ToUniversalTime().ToString('o');client=$Client;status='FAILED';claude='';changed=$false;error=''}
$helperPin=Join-Path $root 'bin\wfp_guard.sha256'
$scope=@{name='Claude';exe=(Join-Path $root 'bin\wfp_guard.exe');manifest=(Join-Path $root 'private\claude-manifest.txt')}
$mutex=$null
$held=$false
$backup=''
function File([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {throw "Missing required file: $Path"}
    if (((Get-Item -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Reparse point refused: $Path"}
}
function Hash([string]$Path) {return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Wfp([hashtable]$Scope,[string[]]$OperationArgs) {
    File $Scope.exe
    File $helperPin
    $helperHash=[IO.File]::ReadAllText($helperPin).Trim()
    if ((Hash $Scope.exe) -ne $helperHash){throw "WFP helper hash invalid: $($Scope.name)"}
    $out = & $Scope.exe @OperationArgs 2>&1
    if ($LASTEXITCODE -ne 0){throw "WFP $($Scope.name) $($OperationArgs[0]) failed: $($out | Out-String)"}
    try {return [int](($out | Out-String | ConvertFrom-Json -ErrorAction Stop).filters)}
    catch {throw "Invalid WFP response for $($Scope.name)"}
}
function Read-Rows([string]$Path) {
    File $Path
    $rows=@([IO.File]::ReadAllLines($Path,[Text.Encoding]::UTF8) | ForEach-Object {
        $line=$_
        if ($line.Length -gt 0 -and $line[0] -eq [char]0xfeff) {$line=$line.Substring(1)}
        if ($line.Length -gt 0 -and $line[0] -ne '#') {
            if ($line.Length -lt 3 -or $line[0] -notin @('p','s') -or
                $line[1] -ne [char]9 -or $line.Substring(2).IndexOf([char]9) -ge 0 -or
                $line.IndexOf([char]0) -ge 0) {throw "Invalid WFP manifest row: $Path"}
            $value=$line.Substring(2)
            if ([string]::IsNullOrWhiteSpace($value)) {throw "Empty WFP manifest identity: $Path"}
            if ($line[0] -eq 'p' -and -not [IO.Path]::IsPathRooted($value)) {throw "WFP executable path must be absolute: $Path"}
            if ($line[0] -eq 's') {
                try {[void][Security.Principal.SecurityIdentifier]::new($value)}
                catch {throw "Invalid WFP package SID: $Path"}
            }
            $line
        }
    })
    if ($rows.Count -lt 1 -or $rows.Count -gt 512){throw "Invalid WFP identity count: $Path"}
    return ,$rows
}
function Resolve-AppContainerSid([string]$PackageFamilyName) {
    if ([string]::IsNullOrWhiteSpace($PackageFamilyName)){throw 'Package family name is required'}
    if(-not ('AISLite.PackageIdentityNative' -as [type])){
        Add-Type -Namespace AISLite -Name PackageIdentityNative -MemberDefinition @'
[DllImport("userenv.dll", CharSet = CharSet.Unicode)]
public static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
[DllImport("advapi32.dll")]
public static extern IntPtr FreeSid(IntPtr sid);
'@
    }
    $nativeSid=[IntPtr]::Zero
    $result=[AISLite.PackageIdentityNative]::DeriveAppContainerSidFromAppContainerName($PackageFamilyName,[ref]$nativeSid)
    if($result -ne 0 -or $nativeSid -eq [IntPtr]::Zero){
        throw "Cannot derive the package SID for $PackageFamilyName (HRESULT 0x$($result.ToString('x8')))"
    }
    try{return ([Security.Principal.SecurityIdentifier]::new($nativeSid)).Value}
    finally{[void][AISLite.PackageIdentityNative]::FreeSid($nativeSid)}
}
function Assert-ManifestPackageSid([string]$Path,[string]$ExpectedSid) {
    $expected=[Security.Principal.SecurityIdentifier]::new($ExpectedSid)
    $sidRows=@((Read-Rows $Path) | Where-Object {$_.StartsWith('s'+[char]9)} | ForEach-Object {$_.Substring(2)})
    if($sidRows.Count -ne 1){throw "WFP manifest must contain exactly one Claude package SID: $Path"}
    $actual=[Security.Principal.SecurityIdentifier]::new($sidRows[0])
    if(!$actual.Equals($expected)){throw "WFP manifest contains the wrong Claude package SID: $Path"}
}
function Write-Changed([string]$Path,[string]$Value) {
    $current=if (Test-Path -LiteralPath $Path){[IO.File]::ReadAllText($Path)}else{''}
    if ($current.TrimStart([char]0xfeff).Replace([string][char]13,'') -eq $Value.Replace([string][char]13,'')){return $false}
    if (!$backup){throw 'Backup directory was not initialized'}
    if (Test-Path -LiteralPath $Path){Copy-Item -LiteralPath $Path -Destination (Join-Path $backup ([IO.Path]::GetFileName($Path))) -Force}
    $temp="$Path.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::WriteAllText($temp,$Value,[Text.UTF8Encoding]::new($false))
        if (Test-Path -LiteralPath $Path){
            $onVolumeBackup="$temp.previous"
            [IO.File]::Replace($temp,$Path,$onVolumeBackup,$true)
            Remove-Item -LiteralPath $onVolumeBackup -Force -ErrorAction SilentlyContinue
        }
        else {[IO.File]::Move($temp,$Path)}
    } finally {if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}}
    return $true
}
function Exes([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Container)){throw "Missing application directory: $Path"}
    $items=@(Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.exe' -ErrorAction Stop)
    if ($items.Count -lt 1 -or $items.Count -gt 450){throw "Unexpected EXE count under: $Path"}
    return @($items | ForEach-Object {$_.FullName})
}
function Manifest([string]$Path,[string[]]$Discovered,[string]$PackageSid){
    try{$canonicalSid=[Security.Principal.SecurityIdentifier]::new($PackageSid).Value}
    catch{throw 'Expected Claude package SID is invalid'}
    $rows=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in (Read-Rows $Path)){
        if($entry.StartsWith('p'+[char]9) -and [IO.Path]::IsPathRooted($entry.Substring(2)) -and
           (Test-Path -LiteralPath $entry.Substring(2) -PathType Leaf)){
            [void]$rows.Add($entry)
        }
    }
    foreach($exe in $Discovered){File $exe;[void]$rows.Add(('p'+[char]9+$exe))}
    [void]$rows.Add(('s'+[char]9+$canonicalSid))
    $result=@($rows | Sort-Object)
    if($result.Count -lt 1 -or $result.Count -gt 512){throw "Invalid new manifest size: $Path"}
    $value=($result -join [Environment]::NewLine)+[Environment]::NewLine
    if([Text.Encoding]::UTF8.GetByteCount($value) -gt 65536){throw 'Manifest too large'}
    return [pscustomobject]@{text=$value;count=$result.Count}
}
try {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $mutex=[Threading.Mutex]::new($false,'Global\AISLiteNative-AutoReconcile')
    try {$held=$mutex.WaitOne(30000)} catch [Threading.AbandonedMutexException] {$held=$true}
    if(!$held){throw 'Concurrent updater did not finish'}
    File (Join-Path $root 'bin\AISLiteNative.exe')
    $config=Join-Path $root 'private\config.json'
    File $config
    $settings=Get-Content -LiteralPath $config -Encoding UTF8 -Raw | ConvertFrom-Json
    $packageSid=Resolve-AppContainerSid 'Claude_pzs8sxrjxfjjc'
    $nativeExe=Join-Path $root 'bin\AISLiteNative.exe'
    $activeNative=@(Get-Process AISLiteNative -ErrorAction SilentlyContinue)
    if($activeNative.Count -gt 0) {
        # Do not mistake a different install's manager for this protected session.
        foreach($process in $activeNative){
            try {$processPath=$process.Path} catch {throw 'Cannot verify active native executable'}
            if([string]::IsNullOrEmpty($processPath) -or
               ![IO.Path]::GetFullPath($processPath).Equals([IO.Path]::GetFullPath($nativeExe),[StringComparison]::OrdinalIgnoreCase)){
                throw 'Unexpected AISLiteNative process; refusing unsynchronized launch'
            }
        }
        Assert-ManifestPackageSid $scope.manifest $packageSid
        # Never rewrite WFP identities while the active native session has them unlocked.
        $report.status='ACTIVE_SESSION_UNCHANGED'
    } else {
        if(@(Get-Process AISLiteWatchdog,Claude -ErrorAction SilentlyContinue).Count -gt 0){throw 'Close existing client/watchdog processes before automatic repair'}
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        if(!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
            throw 'Protected scheduled task must run elevated for WFP repairs'
        }
        # Claude is a Microsoft Store package. Resolve its registered InstallLocation
        # instead of parsing a version number from a stale absolute config path.
        $packages=@(Get-AppxPackage -Name Claude -ErrorAction Stop | Where-Object {$_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'} | Sort-Object Version -Descending)
        $claudeExe=''
        $claudeRoot=''
        foreach($pkg in $packages) {
            $exe=Join-Path $pkg.InstallLocation 'app\claude.exe'
            if(Test-Path -LiteralPath $exe -PathType Leaf){$claudeExe=$exe;$claudeRoot=$pkg.InstallLocation;break}
        }
        if(!$claudeExe) {
            # Support already-pinned executable when package metadata is unavailable.
            $prior=[string]$settings.claude_exe
            if(!(Test-Path -LiteralPath $prior -PathType Leaf)){throw 'Updated Claude package unavailable; refusing unprotected launch'}
            $claudeExe=$prior
            $claudeRoot=Split-Path -Parent (Split-Path -Parent $prior)
        }
        $report.claude=$claudeExe
        $backup=Join-Path $root "backups\auto-update\$stamp"
        $plan=Manifest $scope.manifest (Exes $claudeRoot) $packageSid
        if([string]$settings.claude_exe -ne $claudeExe -or $settings.PSObject.Properties['kiro_exe'] -or
           [IO.File]::ReadAllText($scope.manifest) -ne $plan.text){
            New-Item -ItemType Directory -Path $backup -Force | Out-Null
        }
        $changedManifest=Write-Changed $scope.manifest $plan.text
        if($changedManifest){$report.changed=$true}
        if([string]$settings.claude_exe -ne $claudeExe -or $settings.PSObject.Properties['kiro_exe']){
            $settings.claude_exe=$claudeExe
            $settings.PSObject.Properties.Remove('kiro_exe')
            if(Write-Changed $config (($settings | ConvertTo-Json -Depth 10)+[Environment]::NewLine)){$report.changed=$true}
        }
        # Keep the persistent lock in place while refreshing the base filters.
        $needed=2*$plan.count
        if($changedManifest -or (Wfp $scope @('status-lock')) -ne $needed){
            [void](Wfp $scope @('lock',$scope.manifest,'17891'))
        }
        if((Wfp $scope @('status-lock')) -ne $needed){throw "WFP lock incomplete: $($scope.name)"}
        if($changedManifest -or (Wfp $scope @('status')) -lt $needed){
            [void](Wfp $scope @('install',$scope.manifest,'17891'))
        }
        if((Wfp $scope @('status')) -lt $needed){throw "WFP base incomplete: $($scope.name)"}
        $report.status='READY_LOCKED'
    }
    # Keep the startup mutex until the native process has actually been created.
    # Otherwise simultaneous task invocations can race with WFP edits.
    $launched=Start-Process -FilePath $nativeExe -ArgumentList $Client -WorkingDirectory $root -WindowStyle Hidden -PassThru -ErrorAction Stop
    if($null -eq $launched -or $launched.Id -le 0){throw 'Native manager process creation failed'}
    $report.nativePid=$launched.Id
} catch {
    $report.error=$_.Exception.Message
    $report.status='FAILED'
} finally {
    if($held){$mutex.ReleaseMutex()}
    if($null -ne $mutex){$mutex.Dispose()}
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    [IO.File]::WriteAllText($log,($report | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($summary,("$($report.status) $($report.error)"+[Environment]::NewLine+"Report: $log"+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
}
if($report.status -eq 'FAILED'){exit 1}
exit 0
