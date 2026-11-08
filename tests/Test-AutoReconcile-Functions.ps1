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
    $folder=Join-Path $root 'Program Files\Kiro Crew'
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
    $controlPath=Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\Wfp-Control.ps1'
    $controlTokens=$null;$controlErrors=$null
    $controlAst=[Management.Automation.Language.Parser]::ParseFile($controlPath,[ref]$controlTokens,[ref]$controlErrors)
    if($controlErrors -and $controlErrors.Count -gt 0){throw 'Wfp-Control parser errors'}
    $countAst=$controlAst.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Count-Lines'
    },$true)
    if(!$countAst){throw 'Wfp-Control Count-Lines function missing'}
    . ([scriptblock]::Create($countAst.Extent.Text))
    if((Count-Lines $manifest) -ne 1){throw 'Wfp-Control rejected a valid path containing spaces'}
    if(!(Test-Path -LiteralPath (Join-Path $backup 'claude-manifest.txt'))){throw 'Backup missing'}
    if((Write-Changed $manifest $plan.text)){throw 'Repeated reconciliation should be idempotent'}
    $inventory=@(Exes $folder)
    $canonical=(Get-Item -LiteralPath $next).FullName
    if($inventory.Count -ne 1 -or [string]$inventory[0] -ne [string]$canonical){throw "Executable discovery failed: $($inventory -join ', ')"}
    Write-Host 'AUTO-RECONCILE FUNCTION TESTS PASSED (paths with spaces)'
} finally {
    if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
}
