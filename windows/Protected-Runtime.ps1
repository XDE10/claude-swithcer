#Requires -Version 5.1

function Get-ProtectedRuntimeRoot {
    if (-not [Environment]::Is64BitProcess) { throw 'Use a 64-bit PowerShell host.' }
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if (-not $programFiles) { throw 'Windows Program Files directory is unavailable.' }
    $parent = Get-Item -LiteralPath $programFiles -Force
    if (-not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Program Files must be a local, non-reparse directory.'
    }
    return (Join-Path $parent.FullName 'AI Switcher Lite')
}

function Assert-ProtectedRuntimeItem([IO.FileSystemInfo]$Item, [switch]$Root) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Protected runtime rejects reparse points: $($Item.FullName)"
    }
    $acl = Get-Acl -LiteralPath $Item.FullName
    $sidType = [Security.Principal.SecurityIdentifier]
    $rules = $acl.GetAccessRules($true, $true, $sidType)
    if ($Root -and (-not $Item.PSIsContainer -or -not $acl.AreAccessRulesProtected -or
        $acl.GetOwner($sidType).Value -ne 'S-1-5-32-544')) {
        throw "Protected runtime has an unexpected owner or inheritance: $($Item.FullName)"
    }
    # OWNER RIGHTS removes the owner's implicit WRITE_DAC, including for
    # runtime files created with the interactive account as their owner.
    $expected = @{
        'S-1-5-18' = [Security.AccessControl.FileSystemRights]::FullControl
        'S-1-5-32-544' = [Security.AccessControl.FileSystemRights]::FullControl
        'S-1-3-4' = [Security.AccessControl.FileSystemRights]::ReadPermissions
    }
    $inheritance = if ($Item.PSIsContainer) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    foreach ($rule in $rules) {
        if (-not $Item.PSIsContainer -and $Item.Name -eq 'AISLiteNative.exe' -and $Item.Directory.Name -eq 'bin' -and
            $rule.IdentityReference.Value -eq 'S-1-5-32-545' -and $rule.AccessControlType -eq 'Allow' -and
            $rule.FileSystemRights -eq ([Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
                [Security.AccessControl.FileSystemRights]::Synchronize) -and -not $rule.IsInherited) {
            continue
        }
        $sid = $rule.IdentityReference.Value
        if (-not $expected.ContainsKey($sid) -or $rule.AccessControlType -ne 'Allow' -or
            $rule.FileSystemRights -ne $expected[$sid] -or
            [string]$rule.InheritanceFlags -ne $inheritance -or $rule.PropagationFlags -ne 'None') {
            throw "Unexpected protected runtime access rule: $($Item.FullName)"
        }
        $expected.Remove($sid)
    }
    if ($expected.Count) { throw "Incomplete protected runtime ACL: $($Item.FullName)" }
}

function Assert-ProtectedRuntimeTree([string]$Path, [switch]$Root) {
    $item = Get-Item -LiteralPath $Path -Force
    Assert-ProtectedRuntimeItem $item -Root:$Root
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force) {
            Assert-ProtectedRuntimeTree $child.FullName
        }
    }
}

function Initialize-ProtectedRuntime([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)')
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [void][IO.Directory]::CreateDirectory($Path, $acl)
        } else {
            [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
        }
    }
    Assert-ProtectedRuntimeTree $Path -Root
}
