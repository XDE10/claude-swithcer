#Requires -Version 5.1
# Short-lived, fail-closed native-task startup reconciler. Never unlock WFP or start apps.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Claude','Kiro')][string]$Client)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$dir=Join-Path $root 'reports\auto-update'
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$log=Join-Path $dir "reconcile-$stamp.json"
$summary=Join-Path $dir 'latest.txt'
$report=[ordered]@{time=(Get-Date).ToUniversalTime().ToString('o');client=$Client;status='FAILED';claude='';kiro='';changed=$false;error=''}
$hashes=@{'wfp_guard.exe'='881d4854271fb4ecb5d306d5060bdf1acd9fb7358e61965df412913f7fab84c4';'KiroWfp.exe'='10ce260fec316c54904dc8f4d38d7229bf6cb29a8c50976f0f874e27cd20a4aa'}
$scopes=@(
    @{name='Claude';exe=(Join-Path $root 'bin\wfp_guard.exe');manifest=(Join-Path $root 'private\claude-manifest.txt')},
    @{name='Kiro';exe=(Join-Path $root 'bin\KiroWfp.exe');manifest=(Join-Path $root 'private\kiro-manifest.txt')}
)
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
    if ((Hash $Scope.exe) -ne $hashes[[IO.Path]::GetFileName($Scope.exe)]){throw "WFP helper hash invalid: $($Scope.name)"}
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
function Manifest([string]$Path,[string[]]$Discovered){
    $rows=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in (Read-Rows $Path)){
        if($entry.StartsWith('s'+[char]9)){[void]$rows.Add($entry)}
        elseif([IO.Path]::IsPathRooted($entry.Substring(2)) -and (Test-Path -LiteralPath $entry.Substring(2) -PathType Leaf)){
            [void]$rows.Add($entry)
        }
    }
    foreach($exe in $Discovered){File $exe;[void]$rows.Add(('p'+[char]9+$exe))}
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
        # Never rewrite WFP identities while the active native session has them unlocked.
        $report.status='ACTIVE_SESSION_UNCHANGED'
    } else {
        if(@(Get-Process AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0){throw 'Close existing client/watchdog processes before automatic repair'}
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
        $kiroRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\KiroCrew'
        $kiroExe=Join-Path $kiroRoot 'KiroCrew.exe'
        File $kiroExe
        $backend=Join-Path $kiroRoot 'resources\backend-dist\kirocrew-backend'
        File (Join-Path $backend 'python.exe')
        $site=Join-Path $backend 'Lib\site-packages'
        if(!(Test-Path -LiteralPath $site -PathType Container)){throw 'Kiro bundled site-packages missing'}
        $report.claude=$claudeExe
        $report.kiro=$kiroExe
        $backup=Join-Path $root "backups\auto-update\$stamp"
        New-Item -ItemType Directory -Path $backup -Force | Out-Null
        $source=Join-Path $root 'app\kiro_ipc.py'
        File $source
        $expected='70d4e92149668048f8c059ed6819783cd13f1f48175f671fd9ee990077e03030'
        if((Hash $source) -ne $expected){throw 'Pinned IPC source hash mismatch'}
        $module=Join-Path $site 'kiro_ipc.py'
        if(Test-Path -LiteralPath $module){
            if((Hash $module) -ne $expected){throw 'Existing kiro_ipc.py differs from pinned source'}
        } else {
            Copy-Item -LiteralPath $source -Destination $module
            if((Hash $module) -ne $expected){throw 'Kiro IPC copy verification failed'}
            $report.changed=$true
        }
        $pth=Join-Path $site '_kiro_guard_ipc.pth'
        if(Test-Path -LiteralPath $pth){
            $old=[IO.File]::ReadAllText($pth)
            if($old -notmatch 'kiro_ipc' -or ($old.Split([char]10).Count -gt 2)){throw 'Unexpected .pth; refusing to overwrite'}
        }
        if(Write-Changed $pth ('import kiro_ipc'+[Environment]::NewLine)){$report.changed=$true}
        $plans=@(
            (Manifest $scopes[0].manifest (Exes $claudeRoot)),
            (Manifest $scopes[1].manifest (Exes $kiroRoot))
        )
        $changedManifests=$false
        foreach($i in 0,1){
            if(Write-Changed $scopes[$i].manifest $plans[$i].text){$changedManifests=$true;$report.changed=$true}
        }
        if([string]$settings.claude_exe -ne $claudeExe -or [string]$settings.kiro_exe -ne $kiroExe){
            $settings.claude_exe=$claudeExe
            $settings.kiro_exe=$kiroExe
            if(Write-Changed $config (($settings | ConvertTo-Json -Depth 10)+[Environment]::NewLine)){$report.changed=$true}
        }
        # Never remove emergency locks here. Both helpers are hash-pinned and
        # WFP is updated before the native launcher is permitted to run.
        foreach($i in 0,1){
            $scope=$scopes[$i]
            $needed=2*$plans[$i].count
            if($changedManifests -or (Wfp $scope @('status-lock')) -ne $needed){
                [void](Wfp $scope @('lock',$scope.manifest,'17891'))
            }
            if((Wfp $scope @('status-lock')) -ne $needed){throw "WFP lock incomplete: $($scope.name)"}
            if($changedManifests -or (Wfp $scope @('status')) -lt $needed){
                [void](Wfp $scope @('install',$scope.manifest,'17891'))
            }
            if((Wfp $scope @('status')) -lt $needed){throw "WFP base incomplete: $($scope.name)"}
        }
        $report.status='READY_LOCKED'
    }
    # Keep the startup mutex until the native process has actually been created.
    # Otherwise simultaneous Claude/Kiro task invocations can race with WFP edits.
    $launched=Start-Process -FilePath $nativeExe -ArgumentList $Client -WindowStyle Hidden -PassThru -ErrorAction Stop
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
