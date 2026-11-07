#Requires -Version 5.1
[CmdletBinding()]
param([string]$LegacyRoot='D:\AI_Switcher')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$out=Join-Path (Join-Path (Join-Path $root 'reports') 'migration') (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Force -Path $out|Out-Null
$report=[ordered]@{kind='READ_ONLY_MIGRATION_AUDIT';utc=(Get-Date).ToUniversalTime().ToString('o');legacyRootExists=[bool](Test-Path -LiteralPath $LegacyRoot);tasks=@();protectedScopes=@();nativeHelpers=@();warnings=@();canDeleteOld=$false}
foreach($name in @('ClaudeNetworkGuard','ClaudeProcessExitEnforcer','ClaudeGuardFirewallRefresh','ClaudeIPv6BindingWatchdog','KiroNetworkProtection','ClaudeBodyguard','ClaudeGuardTray')){
    try{
        $t=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if($t){$report.tasks+=@{name=$name;enabled=[bool]$t.Settings.Enabled;state=[string]$t.State}}
    }catch{$report.warnings+=('Unable to query task '+$name)}
}
foreach($pair in @(@{file='manifest.txt';tool='wfp_guard.exe'},@{file='kiro-manifest.txt';tool='KiroWfp.exe'})){
    $manifest=Join-Path $LegacyRoot ('system\'+$pair.file)
    $exe=Join-Path $LegacyRoot ('system\'+$pair.tool)
    $n=0
    if(Test-Path -LiteralPath $manifest){$n=@(Get-Content -LiteralPath $manifest -Encoding UTF8|Where-Object {$_ -match '^[ps]\t\S+'}).Count}
    $report.protectedScopes+=@{family=$pair.file;count=$n}
    if(Test-Path -LiteralPath $exe){
        $value=@{name=$pair.tool;sha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant();statusReadable=$false}
        try{$v=& $exe status 2>$null|ConvertFrom-Json;$value.statusReadable=$true;$value.baseFilterCount=$v.filters}catch{$report.warnings+=('WFP status unavailable: '+$pair.tool)}
        try{$v=& $exe status-lock 2>$null|ConvertFrom-Json;$value.lockFilterCount=$v.filters}catch{$report.warnings+=('WFP lock status unavailable: '+$pair.tool)}
        $report.nativeHelpers+=$value
    }
}
$report|ConvertTo-Json -Depth 8|Out-File (Join-Path $out 'migration-audit.json') -Encoding UTF8
Write-Host ('Read-only report: '+(Join-Path $out 'migration-audit.json'))
Write-Host 'No tasks stopped, no config/credentials exported, no WFP rules changed.'
