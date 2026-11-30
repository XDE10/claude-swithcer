"""Static contracts for the administrator-owned scheduled-task runtime."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SETUP = (ROOT / "windows/Setup-ClaudeGuard.ps1").read_text(encoding="utf-8-sig")
VERIFY = (ROOT / "windows/Verify-NativeTasks.ps1").read_text(encoding="utf-8-sig")
HOST = (ROOT / "windows/Lite-Hidden-TaskHost.vbs").read_text(encoding="utf-8-sig")
LAUNCHER = (ROOT / "Open-Claude.cmd").read_text(encoding="utf-8-sig")


def test_task_targets_only_the_program_files_runtime():
    assert "$runtimeRoot = Join-Path $env:ProgramFiles 'AISLite'" in SETUP
    assert "$hostScript = Join-Path $runtimeRoot 'windows\\Lite-Hidden-TaskHost.vbs'" in SETUP
    assert "$argsText = '//B //Nologo \"' + $hostScript + '\" Claude'" in SETUP
    assert "Copy-Item -LiteralPath $entry.Source -Destination $entry.Destination -Force" in SETUP
    assert "Assert-ProtectedRuntime" in SETUP
    assert SETUP.index("Install-ProtectedRuntime -RefreshState") < SETUP.index(
        "& (Join-Path $sourceRoot 'windows\\Wfp-Control.ps1')"
    )


def test_runtime_acl_denies_medium_integrity_replacement():
    assert "SetAccessRuleProtection($true, $false)" in SETUP
    assert "S-1-5-32-544" in SETUP
    assert "S-1-5-18" in SETUP
    assert "S-1-3-4" in SETUP
    assert "$acl.SetOwner($administratorsSid)" in SETUP
    assert "$taskUserSecurityIdentifier, [Security.AccessControl.FileSystemRights]::ReadAndExecute" in SETUP
    assert "Assert-ProtectedAncestorChain" in SETUP
    assert "DeleteSubdirectoriesAndFiles" in SETUP
    assert "Reparse point refused in protected runtime" in SETUP
    assert "Unexpected executable input in protected runtime" in SETUP


def test_task_dacl_is_read_execute_for_the_launcher_user():
    assert "Unregister-ScheduledTask -TaskName $taskName -Confirm:$false" in SETUP
    assert "Remove-ExistingProtectedTask\n    Install-ProtectedRuntime" in SETUP
    assert "Remove-ExistingProtectedTask\nInstall-ProtectedRuntime -RefreshState" in SETUP
    assert "-Disable `" in SETUP
    assert "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;" in SETUP
    assert "$registered.SetSecurityDescriptor($taskSddl, 0x10)" in SETUP
    assert "Assert-ProtectedTaskSecurity\n    Enable-ScheduledTask -TaskName $taskName" in SETUP
    assert "Enable-ScheduledTask -TaskName $taskName | Out-Null\n    Assert-ProtectedTaskRegistration" in SETUP
    assert "$actions.Count -ne 1" in SETUP
    assert "0x500D0016" in SETUP
    assert "0x20000020" in SETUP


def test_verifier_checks_runtime_identity_and_task_security():
    assert "$runtimeRoot = Join-Path $env:ProgramFiles 'AISLite'" in VERIFY
    assert "runtimeAclProtected" in VERIFY
    assert "Assert-ProtectedAncestorChain" in VERIFY
    assert "Assert-ProtectedTaskSecurity" in VERIFY
    assert "securityDescriptorProtected" in VERIFY
    assert "principalMatches" in VERIFY
    assert "$actions.Count -eq 1" in VERIFY
    assert "[string]$execute.Value -eq $expectedWscript" in VERIFY
    assert "[string]$arguments.Value -eq $expectedArguments" in VERIFY


def test_protected_launch_behavior_remains_available():
    assert "Auto-Reconcile.ps1" in HOST
    assert "shell.Run(command, 0, True)" in HOST
    assert "-AllowStartIfOnBatteries" in SETUP
    assert "-DontStopIfGoingOnBatteries" in SETUP
    assert r'schtasks.exe" /Run /TN "\AISLite-Protected-Claude"' in LAUNCHER


def test_update_redeploys_code_without_overwriting_state():
    assert "if ($RefreshState -or -not (Test-Path -LiteralPath $configPath -PathType Leaf))" in SETUP
    assert "if ($RefreshState -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf))" in SETUP
    assert "Install-ProtectedRuntime\n    Register-ProtectedTask" in SETUP
    assert "Install-ProtectedRuntime -RefreshState" in SETUP
