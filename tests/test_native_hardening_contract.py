"""Static regression guards for the native failover ordering contract.

These tests are deliberately platform-independent. They do not replace the
Windows fault-injection acceptance test.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_watchdog_uses_short_deadline_outside_startup():
    source = (ROOT / "native/watchdog.c").read_text(encoding="utf-8")
    assert "phase == WATCH_STARTUP ? 90000u : 8000u" in source


def test_watchdog_locks_both_scopes_before_terminating_manager():
    source = (ROOT / "native/watchdog.c").read_text(encoding="utf-8")
    lock_a = source.index("const BOOL claudeLocked = lockScope")
    lock_b = source.index("const BOOL kiroLocked = lockScope")
    terminate = source.index("TerminateProcess(parent, 3)", lock_b)
    assert lock_a < lock_b < terminate


def test_manager_enters_active_phase_before_first_wfp_unlock():
    source = (ROOT / "native/session.cpp").read_text(encoding="utf-8")
    phase = source.index("WATCH_ACTIVE, WATCH_STARTUP")
    unlock = source.index('scope.call(L"unlock")')
    assert phase < unlock


def test_acceptance_checks_kiro_window_and_records_binary_hashes():
    source = (ROOT / "tests/Run-NativeAcceptance.ps1").read_text(encoding="utf-8-sig")
    assert "MainWindowHandle -NE 0" in source
    assert "Candidate manager SHA256" in source
    assert "Prior watchdog SHA256" in source
    assert "Candidate watchdog SHA256" in source
    assert "lifetime high-water sum" in source


def test_acceptance_stages_and_rolls_back_both_native_binaries():
    source = (ROOT / "tests/Run-NativeAcceptance.ps1").read_text(encoding="utf-8-sig")
    assert "AISLiteWatchdog.next.exe" in source
    assert "AISLiteWfpRegression.exe" in source
    assert "watchdogBackup" in source
    assert "Restored both prior native binaries" in source


def test_build_script_produces_both_staged_native_binaries():
    source = (ROOT / "windows/Build-Native.ps1").read_text(encoding="utf-8-sig")
    assert "AISLiteNative.next.exe" in source
    assert "AISLiteWatchdog.next.exe" in source
    assert "AISLiteWfpRegression.exe" in source
    assert "-luuid" in source
    assert "Start-Transcript" in source
    assert "Get-Content -LiteralPath $logPath -Raw" in source


def test_dns_delegation_is_not_claimed_as_covered_by_wfp_probe():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    dns = (ROOT / "docs/DNS_ACCEPTANCE.md").read_text(encoding="utf-8")
    assert "Windows DNS Client delegation is not yet verified" in readme
    assert "does **not** prove" in dns


def test_task_verifier_checks_native_host_and_no_project_scoped_legacy_manager():
    source = (ROOT / "windows/Verify-NativeTasks.ps1").read_text(encoding="utf-8-sig")
    assert r"Lite-Hidden-TaskHost\.vbs" in source
    assert r"bin\AISLiteNative.exe" in source
    assert "projectScopedLegacyManagers" in source
    assert r"reports\verification" in source


def test_source_apply_is_transactional_and_never_replaces_binaries_or_wfp():
    source = (ROOT / "Apply-NativeHardening.ps1").read_text(encoding="utf-8-sig")
    assert "SOURCE_MANIFEST.json" in source
    assert "System.IO.Compression.FileSystem" in source
    assert "Get-FileHash" in source
    assert "packageSha256" in source
    assert "legacyTaskRefs" in source
    assert "Duplicate archive or manifest paths" in source
    assert r"backups\native-source-" in source
    assert "binariesReplaced = $false" in source
    assert "wfpChanged = $false" in source
    assert r"Lite-Hidden-TaskHost\.vbs" in source
    assert "Post-copy SHA-256 mismatch" in source
    assert "Get-Content -LiteralPath $path -Raw" in source


def test_preacceptance_cannot_silently_promote_without_dns_evidence():
    source = (ROOT / "tests/Run-NativeAcceptance.ps1").read_text(encoding="utf-8-sig")
    assert "$releaseApproved = $false" in source
    assert "if (-not $releaseApproved)" in source
    assert "PREACCEPTANCE_PASS" in source
    assert "No production promotion performed" in source


def test_source_apply_handles_comhandler_actions_and_backslash_zip_paths():
    source = (ROOT / "Apply-NativeHardening.ps1").read_text(encoding="utf-8-sig")
    assert "PSObject.Properties[$propertyName]" in source
    assert "Get-ScheduledTaskActionText -Action $_" in source
    assert "Convert-ZipEntryPath" in source
    assert "Replace([char]92, [char]47)" in source
    assert "$_.Arguments" not in source


def test_task_verifier_excludes_its_own_powershell_process_and_handles_comhandler():
    source = (ROOT / "windows/Verify-NativeTasks.ps1").read_text(encoding="utf-8-sig")
    assert "verifierProcessId = $PID" in source
    assert "$_.ProcessId -ne $PID" in source
    assert "PSObject.Properties[$propertyName]" in source
    assert "Get-ScheduledTaskActionText -Action $_" in source
    assert "$_.Arguments" not in source
