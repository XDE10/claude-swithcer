#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$setup = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'windows\Setup-ClaudeGuard.ps1'), [ref]$tokens, [ref]$errors)
if ($errors) { throw 'Setup script failed to parse.' }
$function = $setup.Find({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Resolve-FlClashIdentity'
}, $false)
. ([scriptblock]::Create($function.Extent.Text))

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('flclash-enrollment-test-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
$process = [pscustomobject]@{ Path = (Join-Path $fixture 'FlClashCore.exe'); SessionId = 0; HasExited = $false }
$service = [pscustomobject]@{
    PathName = '"' + (Join-Path $fixture 'FlClashHelperService.exe') + '"'
    StartName = 'LocalSystem'
    State = 'Running'
    ProcessId = 123
}
$taskSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$owner = [pscustomobject]@{ Sid = 'S-1-5-18'; ReturnValue = 0 }
$FlClashCorePath = ''
function Get-LoopbackListenerOwner([int]$Port) { return 456 }
function Get-Process([int]$Id) {
    if ($Id -eq $PID) { return [pscustomobject]@{ SessionId = 1 } }
    return $process
}
function Get-CimInstance([string]$ClassName, [string]$Filter) {
    if ($ClassName -eq 'Win32_Service') { return $service }
    return [pscustomobject]@{ ParentProcessId = 123 }
}
function Invoke-CimMethod($InputObject, [string]$MethodName) { return $owner }
function Assert-Rejected([string]$Message) {
    try {
        $null = Resolve-FlClashIdentity 9090
        throw 'Unsafe enrollment was accepted.'
    } catch {
        if ($_.Exception.Message -notlike $Message) { throw }
    }
}

try {
    [IO.File]::WriteAllText($process.Path, 'fixture file')
    $result = Resolve-FlClashIdentity 9090
    if (-not $result.ServiceMode -or $result.UserSid -ne $taskSid -or
        $result.Sha256 -ne (Get-FileHash -LiteralPath $process.Path).Hash.ToLowerInvariant()) {
        throw 'Expected the unsigned LocalSystem service fixture to enroll by file hash.'
    }
    $service.ProcessId = 999
    Assert-Rejected 'Cannot verify the registered LocalSystem FlClash helper service.'
    $process.SessionId = 1
    $owner.Sid = $taskSid
    Assert-Rejected 'Specify the trusted interactive FlClashCore.exe*'
    $FlClashCorePath = $process.Path
    if ((Resolve-FlClashIdentity 9090).ServiceMode) { throw 'Interactive fixture enrolled as a service.' }
    Write-Host 'FLCLASH ENROLLMENT TESTS PASSED'
} finally {
    [IO.File]::Delete($process.Path)
    [IO.Directory]::Delete($fixture)
}
