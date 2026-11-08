#Requires -Version 5.1
# One-time safe installer; no native binary or WFP mutation.
[CmdletBinding()]
param([string]$ProjectRoot='D:\AI-Switcher\AI_Switcher_Lite_FlClashOnly',[switch]$NoLaunch)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$root=[IO.Path]::GetFullPath($ProjectRoot)
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$backup=Join-Path $root "backups\auto-update-installer\$stamp"
$reportDir=Join-Path $root 'reports\auto-update'
if(!(Test-Path -LiteralPath $root -PathType Container)){throw "Production Lite directory missing: $root"}
if([IO.Path]::GetFullPath($repo).TrimEnd('\') -eq $root.TrimEnd('\')){throw 'Git checkout must be separate from production'}
if(@(Get-Process AISLiteNative,AISLiteWatchdog,Claude,KiroCrew -ErrorAction SilentlyContinue).Count -gt 0){throw 'Close Claude, Kiro and Lite native processes before deployment'}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(!([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Use administrator PowerShell'}
$hostPath=Join-Path $root 'windows\Lite-Hidden-TaskHost.vbs'
foreach($client in @('Claude','Kiro')){
    $task=Get-ScheduledTask -TaskName "AISLite-Protected-$client" -ErrorAction Stop
    if($task.State -eq 'Disabled' -or [string]$task.Principal.RunLevel -ne 'Highest'){throw "Task must be elevated and enabled: $client"}
    $match=@($task.Actions | Where-Object {
        $_.Execute -match '(?i)wscript\.exe$' -and
        $_.Arguments.IndexOf($hostPath,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and
        $_.Arguments -match [regex]::Escape($client)
    })
    if($match.Count -ne 1){throw "Protected scheduled task does not point to production task host: $client"}
}
$module=Join-Path $repo 'app\kiro_ipc.py'
if(!(Test-Path -LiteralPath $module -PathType Leaf) -or
   (Get-FileHash -LiteralPath $module -Algorithm SHA256).Hash.ToLowerInvariant() -ne '70d4e92149668048f8c059ed6819783cd13f1f48175f671fd9ee990077e03030'){throw 'Pinned IPC source missing or changed'}
$preflight=Join-Path $repo 'windows\Auto-Reconcile.ps1'
if(!(Test-Path -LiteralPath $preflight -PathType Leaf)){throw 'Missing startup preflight'}
$tokens=$null;$errorsFound=$null
[void][Management.Automation.Language.Parser]::ParseFile($preflight,[ref]$tokens,[ref]$errorsFound)
if($errorsFound -and $errorsFound.Count -gt 0){throw "Preflight parser errors: $($errorsFound | Out-String)"}
$files=@('windows\Auto-Reconcile.ps1','windows\Wfp-Control.ps1','windows\Lite-Hidden-TaskHost.vbs','windows\Verify-NativeTasks.ps1','app\kiro_ipc.py')
New-Item -ItemType Directory -Path $backup,$reportDir -Force | Out-Null
$changed=New-Object 'System.Collections.Generic.List[string]'
$created=New-Object 'System.Collections.Generic.List[string]'
try{
    foreach($rel in $files){
        $source=Join-Path $repo $rel
        $dest=Join-Path $root $rel
        if(!(Test-Path -LiteralPath $source -PathType Leaf)){throw "Source missing: $rel"}
        New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
        $original=Join-Path $backup $rel
        if(Test-Path -LiteralPath $dest){
            New-Item -ItemType Directory -Path (Split-Path -Parent $original) -Force | Out-Null
            Copy-Item -LiteralPath $dest -Destination $original -Force
        }else{$created.Add($dest)}
        $changed.Add($rel)
        $temp="$dest.stage-$([guid]::NewGuid().ToString('N'))"
        try{
            Copy-Item -LiteralPath $source -Destination $temp -Force
            if(Test-Path -LiteralPath $dest){
                $onVolumeBackup="$temp.previous"
                [IO.File]::Replace($temp,$dest,$onVolumeBackup,$true)
                Remove-Item -LiteralPath $onVolumeBackup -Force -ErrorAction SilentlyContinue
            }
            else{[IO.File]::Move($temp,$dest)}
        }finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}}
        if((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $dest).Hash){throw "Install hash mismatch: $rel"}
    }
    $hostText=[IO.File]::ReadAllText($hostPath)
    $reconcilerText=[IO.File]::ReadAllText((Join-Path $root 'windows\Auto-Reconcile.ps1'))
    if(!$hostText.Contains('Auto-Reconcile.ps1') -or !$hostText.Contains('WScript.Quit rc') -or
       !$reconcilerText.Contains('Start-Process -FilePath $nativeExe')){throw 'Task host or reconciler missing protected native launch'}
}catch{
    foreach($rel in $changed){
        $dest=Join-Path $root $rel
        $original=Join-Path $backup $rel
        if(Test-Path -LiteralPath $original){Copy-Item -LiteralPath $original -Destination $dest -Force}
        elseif($created.Contains($dest) -and (Test-Path -LiteralPath $dest)){Remove-Item -LiteralPath $dest -Force}
    }
    throw
}
Write-Host 'AUTO-UPDATE ENTRY INSTALLED' -ForegroundColor Green
Write-Host "Backup: $backup"
Write-Host 'Production EXEs and WFP filters unchanged.'
if(!$NoLaunch){
    $started=Get-Date
    Start-ScheduledTask -TaskName 'AISLite-Protected-Kiro'
    $latest=$null
    for($i=0;$i -lt 35;$i++){
        Start-Sleep -Seconds 1
        $candidate=Get-ChildItem -LiteralPath $reportDir -File -Filter 'reconcile-*.json' -ErrorAction SilentlyContinue |
            Where-Object {$_.LastWriteTime -ge $started.AddSeconds(-1)} |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if($candidate){$latest=$candidate;break}
    }
    if(!$latest){throw "No fresh startup report; check $reportDir\latest.txt"}
    $result=Get-Content -LiteralPath $latest.FullName -Raw | ConvertFrom-Json
    Get-Content -LiteralPath (Join-Path $reportDir 'latest.txt')
    if($result.status -notin @('READY_LOCKED','ACTIVE_SESSION_UNCHANGED')){throw "Protected launch blocked: $($result.error)"}
    Write-Host 'Startup reconciliation passed; app may need additional startup time.'
    Get-Process KiroCrew -ErrorAction SilentlyContinue | Select-Object Id,ProcessName
}
