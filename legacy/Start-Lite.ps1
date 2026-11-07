#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Claude','Kiro')][string]$Client='Claude',
    [switch]$AuditOnly
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$startup=[Diagnostics.Stopwatch]::StartNew()
$root=Split-Path -Parent $PSScriptRoot
$cfg=Join-Path $root 'private\config.json'
$runtime=Join-Path $root 'runtime'
$queue=Join-Path $runtime 'session-requests'
$ready=Join-Path $runtime 'gateway-ready.json'
$stateFile=Join-Path $runtime 'session-status.json'
$manifestPaths=@{
    Claude=(Join-Path $root 'private\claude-manifest.txt');
    Kiro=(Join-Path $root 'private\kiro-manifest.txt')
}
$legacy=@('ClaudeNetworkGuard','ClaudeProcessExitEnforcer','ClaudeGuardFirewallRefresh','ClaudeIPv6BindingWatchdog','KiroNetworkProtection','ClaudeBodyguard','ClaudeGuardTray')

function Find-Python311 {
    # Reuse a working interpreter; avoid the Windows PowerShell 5.1 quote parsing pitfall.
    $candidates=@(
        'D:\Python\Python311\python.exe',
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        'C:\Program Files\Python311\python.exe'
    )
    foreach($cmd in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)){
        if($cmd -and $cmd.Source){$candidates+=@($cmd.Source)}
    }
    foreach($candidate in ($candidates|Select-Object -Unique)){
        if(-not (Test-Path -LiteralPath $candidate -PathType Leaf)){continue}
        try {
            $output=& $candidate -c 'import sys; print(int(sys.version_info[:2] == (3,11)))' 2>$null
            if($LASTEXITCODE -eq 0 -and "$(($output|Select-Object -First 1))".Trim() -eq '1'){
                return $candidate
            }
        } catch {}
    }
    throw 'Python 3.11 executable not found. No WFP changes attempted.'
}
function Get-LegacyEnabled {
    Get-ScheduledTask -ErrorAction Stop |
        Where-Object { $_.TaskName -in $legacy -and $_.State -ne 'Disabled' } |
        Select-Object -ExpandProperty TaskName
}
function Assert-QueueSafe {
    foreach($p in @($runtime,$queue)){
        if(Test-Path -LiteralPath $p){
            if((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Session directory is a reparse point'}
        }
    }
}
function Get-MatchingPaths {
    $result=@{Claude=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);Kiro=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)}
    foreach($scope in @('Claude','Kiro')){
        if(-not (Test-Path -LiteralPath $manifestPaths[$scope] -PathType Leaf)){throw 'Protected manifest missing'}
        $items=@(Get-Content -LiteralPath $manifestPaths[$scope] -Encoding UTF8)
        foreach($line in $items){
            if(-not $line.StartsWith("p`t")){continue}
            $p=$line.Substring(2).Trim()
            if($p){$null=$result[$scope].Add($p)}
        }
    }
    # Configured executable paths MUST be included in the WFP-bound manifests.
    # Simply adding them to the monitoring set would be a fail-open leak risk.
    if(-not $result['Claude'].Contains([string]$info.claude_exe) -or
       -not $result['Kiro'].Contains([string]$info.kiro_exe)){
        throw 'Configured application is not covered by its WFP identity manifest'
    }
    return $result
}
function Get-RunningScope([hashtable]$paths){
    # Read process inventory only while a protected session is active.
    # No WMI polling occurs once the project session has ended.
    $found=@{Claude=@();Kiro=@()}
    $all=@(Get-CimInstance Win32_Process -ErrorAction Stop)
    foreach($p in $all){
        $path=[string]$p.ExecutablePath
        if(-not $path){continue}
        foreach($scope in @('Claude','Kiro')){
            if($paths[$scope].Contains($path)){
                $found[$scope]+=[pscustomobject]@{Pid=[int]$p.ProcessId;CreationDate=[string]$p.CreationDate;ExecutablePath=$path}
            }
        }
    }
    return $found
}
function Put-JsonAtomic([string]$path,[object]$data){
    $tmp=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try {
        [IO.File]::WriteAllText($tmp,($data|ConvertTo-Json -Compress -Depth 5),[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($tmp,$path)
    } finally {if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}}
}
function Send-Request([string]$client){
    # Only the existing manager can open/lock WFP; callers only submit requests.
    Assert-QueueSafe
    for($i=0;$i -lt 30;$i++){
        if(Test-Path -LiteralPath $queue -PathType Container){break}
        Start-Sleep -Milliseconds 200
    }
    if(-not (Test-Path -LiteralPath $queue -PathType Container)){throw 'Manager request directory unavailable'}
    $id=[guid]::NewGuid().ToString('N')
    $request=Join-Path $queue ($id+'.request.json')
    $ack=Join-Path $queue ($id+'.ack.json')
    Put-JsonAtomic $request ([ordered]@{id=$id;client=$client;utc=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()})
    try {
        for($i=0;$i -lt 100;$i++){
            if(Test-Path -LiteralPath $ack){
                $r=Get-Content -LiteralPath $ack -Raw -Encoding UTF8|ConvertFrom-Json
                if(-not $r.accepted){throw 'Session manager rejected launch request'}
                Write-Host ("$client request accepted by the existing Lite session")
                return
            }
            Start-Sleep -Milliseconds 200
        }
        throw 'Session manager did not acknowledge request; no unprotected application was launched'
    } finally {
        foreach($f in @($request,$ack)){Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue}
    }
}
function Invoke-ElevatedWfp([string]$mode,[int]$targetProcessId,[string]$readyPath){
    $script=Join-Path $PSScriptRoot 'Wfp-Control.ps1'
    $args=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$script+'"'),'-Mode',$mode,'-Apply','-Root',('"'+$root+'"'))
    if($mode -eq 'Open'){$args+=@('-ReadyFile',('"'+$readyPath+'"'),'-ExpectedPid',[string]$targetProcessId)}
    # LITE_INLINE_WFP_WHEN_ELEVATED: avoid a second console in a highest-privilege task.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isElevated = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isElevated) {
        $wfpParams = @{ Mode = $mode; Apply = $true; Root = $root }
        if ($mode -eq 'Open') {
            $wfpParams.ReadyFile = $readyPath
            $wfpParams.ExpectedPid = $targetProcessId
        }
        & $script @wfpParams | Out-Null
        if ($LASTEXITCODE -ne 0) { throw ('WFP ' + $mode + ' failed') }
        return
    }
    $p=Start-Process -FilePath powershell.exe -Verb RunAs -ArgumentList ($args -join ' ') -Wait -PassThru
    if($p.ExitCode -ne 0){throw ('WFP '+$mode+' failed or was cancelled')}
}

if(-not (Test-Path -LiteralPath $cfg -PathType Leaf)){throw 'Lite private configuration missing'}
$info=Get-Content -LiteralPath $cfg -Raw -Encoding UTF8|ConvertFrom-Json
if(-not $info.claude_exe -or -not $info.kiro_exe){throw 'Both protected client paths are required'}
if(-not (Test-Path -LiteralPath $info.claude_exe -PathType Leaf) -or -not (Test-Path -LiteralPath $info.kiro_exe -PathType Leaf)){throw 'Protected client EXE missing'}
if($AuditOnly){
    $null=Find-Python311
    $enabled=@(Get-LegacyEnabled)
    $null=Get-MatchingPaths
    Write-Output ('LITE_SESSION_STATIC_PREFLIGHT_OK; legacy active='+$enabled.Count+' (no WFP mutation, no app launched)')
    return
}
# The mutex is project-specific and shared across process invocations.
$sha=[Security.Cryptography.SHA256]::Create()
try {
    $digest=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant()))
    $mutexHash=([BitConverter]::ToString($digest)).Replace('-','').Substring(0,20)
} finally {$sha.Dispose()}
$mutex=[Threading.Mutex]::new($false,('Global\AI_Switcher_Lite_'+$mutexHash))
$owned=$false
try {$owned=$mutex.WaitOne(0)} catch [Threading.AbandonedMutexException] {$owned=$true}
if(-not $owned){
    try {Send-Request $Client} finally {$mutex.Dispose()}
    return
}

$gate=$null
$locked=$false
$failure=$null
$lastInventory=@{Claude=@();Kiro=@()}
$active=@{Claude=$false;Kiro=$false}
$lastSeen=@{Claude=[DateTime]::MinValue;Kiro=[DateTime]::MinValue}
$launchedAt=@{Claude=[DateTime]::MinValue;Kiro=[DateTime]::MinValue}
$known=@{}
$managed=@{Claude=$null;Kiro=$null}
$sessionStart=[DateTime]::UtcNow
$emptySince=$null

function Start-ManagedClient([string]$scope){
    if($scope -notin @('Claude','Kiro')){throw 'Unknown client name'}
    $path=if($scope -eq 'Claude'){[string]$info.claude_exe}else{[string]$info.kiro_exe}
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'Protected client EXE not present'}
    $live=Get-RunningScope $paths
    if(@($live[$scope]|Where-Object ExecutablePath -eq $path).Count -gt 0){
        # Same protected application is already running under this session.
        $active[$scope]=$true
        $lastSeen[$scope]=[DateTime]::UtcNow
        return
    }
    $env:HTTP_PROXY='http://127.0.0.1:17891'
    $env:HTTPS_PROXY='http://127.0.0.1:17891'
    $env:ALL_PROXY='http://127.0.0.1:17891'
    $env:http_proxy=$env:HTTP_PROXY
    $env:https_proxy=$env:HTTPS_PROXY
    $env:all_proxy=$env:ALL_PROXY
    $env:NO_PROXY=if($scope -eq 'Kiro'){'localhost,127.0.0.1,::1'}else{''}
    $arguments=@('--proxy-server=http://127.0.0.1:17891')
    $proc=Start-Process -FilePath $path -ArgumentList $arguments -WorkingDirectory (Split-Path -Parent $path) -PassThru
    if(-not $proc -or $proc.Id -le 0){throw 'Protected process did not start'}
    $managed[$scope]=$proc
    $active[$scope]=$true
    $launchedAt[$scope]=[DateTime]::UtcNow
    $lastSeen[$scope]=[DateTime]::UtcNow
    Write-Host ("{0} process started (PID {1})" -f $scope,$proc.Id)
}
function Consume-Requests {
    $requests=@(Get-ChildItem -LiteralPath $queue -Filter '*.request.json' -File -ErrorAction Stop | Sort-Object LastWriteTime | Select-Object -First 20)
    foreach($f in $requests){
        $id=[IO.Path]::GetFileName($f.Name).Replace('.request.json','')
        if($id -notmatch '^[0-9a-fA-F]{32}$'){continue}
        $response=[ordered]@{accepted=$false;id=$id}
        try {
            $r=Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8|ConvertFrom-Json
            $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$r.utc
            if([string]$r.id -ne $id -or $age -lt -2 -or $age -gt 30){throw 'Request expired or invalid'}
            if([string]$r.client -notin @('Claude','Kiro')){throw 'Unknown request client'}
            if(-not $gate -or $gate.HasExited -or -not (Test-Path -LiteralPath $ready)){throw 'Gateway is not ready'}
            Start-ManagedClient ([string]$r.client)
            $response.accepted=$true
        } catch {
            # Do not leak local file paths or other secrets into acknowledgement files.
            $response.accepted=$false
        } finally {
            $ack=Join-Path $queue ($id+'.ack.json')
            if(-not (Test-Path -LiteralPath $ack)){Put-JsonAtomic $ack $response}
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        }
    }
}
try {
    $pythonExe=Find-Python311
    $enabled=@(Get-LegacyEnabled)
    $paths=Get-MatchingPaths
    if($enabled.Count){throw ('Legacy protection tasks still enabled; zero WFP mutation: '+($enabled -join ', '))}
    Assert-QueueSafe
    New-Item -ItemType Directory -Force -Path $queue|Out-Null
    Assert-QueueSafe
    # Do not process requests left over from prior sessions.
    Get-ChildItem -LiteralPath $queue -File -ErrorAction Stop | Where-Object LastWriteTimeUtc -lt ([DateTime]::UtcNow.AddSeconds(-35)) | Remove-Item -Force -ErrorAction SilentlyContinue
    if(Test-Path -LiteralPath $stateFile){
        # A previous interrupted session must be investigated, never silently reused.
        throw 'Stale session status exists; no WFP changes attempted'
    }
    Put-JsonAtomic $stateFile ([ordered]@{pid=$PID;startedUtc=$sessionStart.ToString('o');status='STARTING'})
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue

    $inspect=@(& (Join-Path $PSScriptRoot 'Wfp-Control.ps1') -Mode Inspect -Root $root)
    if($inspect.Count -ne 2 -or @($inspect|Where-Object {-not $_.locked}).Count -ne 0){throw 'Both persistent WFP emergency locks are required'}

    $gateLog=Join-Path $root 'logs\lite-gate.log'
    $null=New-Item -ItemType Directory -Force -Path (Split-Path -Parent $gateLog)
    $gate=Start-Process -FilePath $pythonExe -ArgumentList @(('"'+(Join-Path $root 'app\gate.py')+'"'),'run','--config',('"'+$cfg+'"'),'--ready-file',('"'+$ready+'"'),'--parent-pid',([string]$PID)) -RedirectStandardError $gateLog -WindowStyle Hidden -PassThru
    for($i=0;$i -lt 80;$i++){
        if($gate.HasExited){throw 'Gateway exited during verification'}
        if(Test-Path -LiteralPath $ready){break}
        Start-Sleep -Milliseconds 250
    }
    if(-not (Test-Path -LiteralPath $ready)){throw 'Gateway readiness timeout'}
    # A separate Mihomo executable on 17892 would silently reintroduce the old
    # dependency. The forced listener MUST belong to the running FlClash core
    # exposing the authenticated controller on port 9090.
    Write-Host ("Proxy verified after {0:N1}s" -f $startup.Elapsed.TotalSeconds)
    $sockets=@(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort @([int]$info.controller_port,17892) -ErrorAction Stop)
    $controllerSockets=@($sockets|Where-Object LocalPort -eq ([int]$info.controller_port))
    $upstreamSockets=@($sockets|Where-Object LocalPort -eq 17892)
    if($controllerSockets.Count -ne 1 -or $upstreamSockets.Count -ne 1 -or
       $controllerSockets[0].OwningProcess -ne $upstreamSockets[0].OwningProcess){
        throw 'The dedicated 17892 listener is not owned by the active FlClash controller process'
    }
    Invoke-ElevatedWfp 'Open' $gate.Id $ready
    Write-Host ("WFP ready after {0:N1}s" -f $startup.Elapsed.TotalSeconds)
    Put-JsonAtomic ($stateFile+'.active') ([ordered]@{pid=$PID;startedUtc=$sessionStart.ToString('o');status='ACTIVE'})
    Move-Item -LiteralPath ($stateFile+'.active') -Destination $stateFile -Force
    Start-ManagedClient $Client

    Write-Host 'Lite protected session active. Additional Claude/Kiro launchers will join this session.'
    while($true){
        if($gate.HasExited -or -not (Test-Path -LiteralPath $ready)){throw 'Gateway stopped or lease invalid'}
        Consume-Requests
        $lastInventory=Get-RunningScope $paths
        $now=[DateTime]::UtcNow
        foreach($scope in @('Claude','Kiro')){
            $found=@($lastInventory[$scope])
            foreach($p in $found){$known[[string]$p.Pid]=[string]$p.CreationDate}
            $appPath=if($scope -eq 'Claude'){[string]$info.claude_exe}else{[string]$info.kiro_exe}
            if(@($found|Where-Object ExecutablePath -eq $appPath).Count){
                $lastSeen[$scope]=$now
            } elseif($active[$scope] -and ($now-$lastSeen[$scope]).TotalSeconds -gt 30){
                # Allow Electron main-process handoff without prematurely locking the other app.
                $active[$scope]=$false
            }
        }
        if($active['Claude'] -or $active['Kiro']){$emptySince=$null}
        else {
            if(-not $emptySince){$emptySince=$now}
            if(($now-$emptySince).TotalSeconds -gt 6){
                # Check incoming requests once more before committing shutdown.
                Consume-Requests
                if(-not $active['Claude'] -and -not $active['Kiro']){break}
            }
        }
        for($i=0;$i -lt 32;$i++){
            Start-Sleep -Milliseconds 250
            if($gate.HasExited -or -not (Test-Path -LiteralPath $ready)){break}
            if([IO.Directory]::GetFiles($queue,'*.request.json').Length){
                Consume-Requests
            }
        }
    }
} catch {
    $failure=$_.Exception.Message
    Write-Warning ('Lite session stopped: '+$failure)
} finally {
    # Emergency lock must be restored BEFORE stopping the gateway or protected clients.
    # If elevation is denied, do not pretend to have completed zero-resident shutdown.
    if($gate){
        try {Invoke-ElevatedWfp 'Lock' 0 ''; $locked=$true}
        catch {Write-Warning 'Emergency lock not confirmed: preserved current WFP base rules; do not delete installation'}
    } else {
        # No WFP Open attempt occurred, so nothing in this session was unlocked.
        $locked=$true
    }
    if($locked){
        if($failure){
            # Only stop PIDs witnessed during this session, with matching process
            # creation time, to avoid killing a PID which Windows has reused.
            try {
                $latest=Get-RunningScope $paths
                foreach($scope in @('Claude','Kiro')){
                    foreach($p in $latest[$scope]){
                        $pidText=[string]$p.Pid
                        if($known.ContainsKey($pidText) -and $known[$pidText] -eq [string]$p.CreationDate){
                            try {Stop-Process -Id $p.Pid -Force -ErrorAction Stop}catch{}
                        }
                    }
                }
            } catch {}
        }
        if($gate -and -not $gate.HasExited){try{Stop-Process -Id $gate.Id -Force -ErrorAction Stop}catch{}}
        Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
    }
    if($owned){$mutex.ReleaseMutex()}
    $mutex.Dispose()
}
if(-not $locked){exit 3}
if($failure){exit 1}

