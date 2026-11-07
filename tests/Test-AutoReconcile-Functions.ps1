#Requires -Version 5.1
# CI-only function tests in an isolated temporary directory. Never call WFP helpers.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$source=Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\Auto-Reconcile.ps1'
$tokens=$null
$errorsFound=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errorsFound)
if($errorsFound -and $errorsFound.Count -gt 0){throw 'Auto-Reconcile parse errors'}
$names=@('File','Read-Rows','Write-Changed','Manifest','Exes')
$definitions=@($ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $names -contains $node.Name
},$true) | ForEach-Object {$_.Extent.Text})
if($definitions.Count -ne $names.Count){throw 'Missing reconciler function definitions'}
. ([scriptblock]::Create(($definitions -join [Environment]::NewLine)))
$root=Join-Path $env:TEMP ('aislite-functions-' + [guid]::NewGuid().ToString('N'))
$backup=Join-Path $root 'backups'
try{
    $folder=Join-Path $root 'app'
    New-Item -ItemType Directory -Path $folder,$backup -Force | Out-Null
    $old=Join-Path $folder 'old.exe'
    $next=Join-Path $folder 'next.exe'
    [IO.File]::WriteAllText($old,'old')
    [IO.File]::WriteAllText($next,'new')
    $manifest=Join-Path $root 'claude-manifest.txt'
    $tab=[string][char]9
    $content='p'+$tab+$old+[Environment]::NewLine
    [IO.File]::WriteAllText($manifest,$content,[Text.UTF8Encoding]::new($false))
    $plan=Manifest $manifest @($next)
    if($plan.count -ne 2 -or !$plan.text.Contains($old) -or !$plan.text.Contains($next)){
        throw "Old and new identities must both be protected: $($plan.count)"
    }
    [IO.File]::Delete($old)
    $plan=Manifest $manifest @($next)
    if($plan.count -ne 1 -or $plan.text.Contains($old)){
        throw 'Stale executable identities must be retired after uninstall'
    }
    if(!(Write-Changed $manifest $plan.text)){throw 'Updated manifest not written'}
    if((Read-Rows $manifest).Count -ne 1){throw 'Saved manifest count wrong'}
    if(!(Test-Path -LiteralPath (Join-Path $backup 'claude-manifest.txt'))){throw 'Backup missing'}
    if((Write-Changed $manifest $plan.text)){throw 'Repeated reconciliation should be idempotent'}
    $inventory=@(Exes $folder)
    if($inventory.Count -ne 1 -or [string]$inventory[0] -ne [string]$next){throw ('Executable discovery failed: count='+$inventory.Count+' got='+($inventory|Out-String)+' expected='+$next+' type='+$inventory[0].GetType().FullName)}
    Write-Host 'AUTO-RECONCILE FUNCTION TESTS PASSED'
} finally {
    if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
}
