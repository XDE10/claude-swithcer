#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\Protected-Runtime.ps1')

if ((Split-Path -Leaf (Get-ProtectedRuntimeRoot)) -ne 'AI Switcher Lite') {
    throw 'Unexpected installed runtime root.'
}

$safeAncestor = [Security.AccessControl.DirectorySecurity]::new()
$safeAncestor.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;BA)(A;;0x4;;;AU)')
Assert-ProtectedAncestorAcl $safeAncestor 'fixture'
$unsafeAncestor = [Security.AccessControl.DirectorySecurity]::new()
$unsafeAncestor.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;BA)(A;;0x40;;;AU)')
try {
    Assert-ProtectedAncestorAcl $unsafeAncestor 'fixture'
    throw 'A delete-child grant passed ancestor validation.'
} catch {
    if ($_.Exception.Message -notlike 'Protected runtime ancestor grants replacement rights:*') { throw }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('AISLite-runtime-test-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $root) { throw 'Temporary test path already exists.' }
try {
    [void][IO.Directory]::CreateDirectory($root)
    $rejected = $false
    try { Assert-ProtectedRuntimeTree $root -Root } catch {
        $rejected = $_.Exception.Message -like 'Protected runtime has an unexpected owner or inheritance:*'
    }
    if (-not $rejected) { throw 'An ordinary directory passed root ACL validation.' }
    [IO.Directory]::Delete($root)

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'Unprotected path rejection passed. Inherited ACL check requires elevation.'
        exit 0
    }

    Initialize-ProtectedRuntime $root
    $bin = Join-Path $root 'bin'
    [void][IO.Directory]::CreateDirectory($bin)
    $file = Join-Path $bin 'test.txt'
    [IO.File]::WriteAllText($file, 'test')
    Assert-ProtectedRuntimeTree $root -Root

    $acl = Get-Acl -LiteralPath $file
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'Write', 'Allow'))
    Set-Acl -LiteralPath $file -AclObject $acl
    $rejected = $false
    try { Assert-ProtectedRuntimeTree $root -Root } catch {
        $rejected = $_.Exception.Message -like 'Unexpected protected runtime access rule:*'
    }
    if (-not $rejected) { throw 'A writable installed file passed ACL validation.' }
    Write-Host 'PROTECTED RUNTIME ACL TESTS PASSED'
} finally {
    $bin = Join-Path $root 'bin'
    if ([IO.Directory]::Exists($bin)) {
        [IO.File]::Delete((Join-Path $bin 'test.txt'))
        [IO.Directory]::Delete($bin)
    }
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root) }
}
