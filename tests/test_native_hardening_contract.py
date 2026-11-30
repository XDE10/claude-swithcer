"""Static regression guards for the native failover ordering and repo hygiene contracts."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_watchdog_uses_short_deadline_outside_startup():
    source = (ROOT / "native/watchdog.c").read_text(encoding="utf-8")
    assert "phase == WATCH_STARTUP ? 90000u : 8000u" in source


def test_watchdog_locks_claude_before_terminating_manager():
    source = (ROOT / "native/watchdog.c").read_text(encoding="utf-8")
    lock_a = source.index("const BOOL claudeLocked = lockScope")
    terminate = source.index("TerminateProcess(parent, 3)", lock_a)
    assert lock_a < terminate


def test_manager_enters_active_phase_before_first_wfp_unlock():
    source = (ROOT / "native/session.cpp").read_text(encoding="utf-8")
    phase = source.index("WATCH_ACTIVE, WATCH_STARTUP")
    unlock = source.index('scope.call(L"unlock")')
    assert phase < unlock


def test_build_script_builds_native_binaries_and_logs():
    source = (ROOT / "windows/Build-Native.ps1").read_text(encoding="utf-8-sig")
    assert "AISLiteNative" in source
    assert "AISLiteWatchdog" in source
    assert "-luuid" in source
    assert "Start-Transcript" in source


def test_task_verifier_checks_exact_installed_action_and_principal():
    source = (ROOT / "windows/Verify-NativeTasks.ps1").read_text(encoding="utf-8-sig")
    assert "Assert-ProtectedRuntimeTree $root -Root" in source
    assert "$actions.Count -eq 1" in source
    assert "$action.Execute -eq $wscript" in source
    assert "$action.Arguments -eq $expectedArguments" in source
    assert "$action.WorkingDirectory -eq $root" in source
    assert "$taskSid.Value -eq $accountSid" in source
    assert "projectScopedLegacyManagers" in source
    assert "verifierProcessId = $PID" in source


def test_manager_validates_filtered_token_before_unlock_and_child_before_resume():
    source = (ROOT / "native/session.cpp").read_text(encoding="utf-8")
    session = source[source.index("static int session("):source.index("int wmain(")]
    launch = source[source.index("static void startApp("):source.index("static void verifyLegacyInChild(")]
    assert session.index("loadDesktopToken(desktop)") < session.index('scope.call(L"unlock")')
    assert "TokenLinkedToken" in source and "TokenElevationTypeLimited" in source
    assert "SECURITY_MANDATORY_HIGH_RID" in source
    assert "CreateProcessW(" not in launch
    assert "CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT" in launch
    assert launch.index("requireDesktopToken(actual.value, desktop)") < launch.index("AssignProcessToJobObject")
    assert launch.index("AssignProcessToJobObject") < launch.index("ResumeThread")
    assert "TerminateProcess(child.value, 1)" in launch


def test_manager_requires_expected_package_sid_before_unlock():
    guard = (ROOT / "native/guard.hpp").read_text(encoding="utf-8")
    source = (ROOT / "native/session.cpp").read_text(encoding="utf-8")
    session = source[source.index("static int session("):source.index("int wmain(")]
    assert "DeriveAppContainerSidFromAppContainerName" in guard
    assert 'L"Claude_pzs8sxrjxfjjc"' in guard
    assert "EqualSid(expectedPackage.value, actual)" in guard
    assert 'require(packageIdentities == 1, "Claude package SID missing or duplicated")' in guard
    assert "executables.push_back(utf8Path(line.substr(2)))" in guard
    assert session.index("const Scope scope(root)") < session.index('scope.call(L"status-lock")')
    assert session.index("const Scope scope(root)") < session.index('scope.call(L"unlock")')


def test_bilingual_readme_and_agents_guide_exist():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    legacy_zh = (ROOT / "README.zh-CN.md").read_text(encoding="utf-8")
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "[English](#ai-switcher-lite)" in readme
    assert "[简体中文](#ai-switcher-lite中文)" in readme
    en, zh = readme.split("# AI Switcher Lite（中文）", 1)
    for command in ("Build-Native.ps1", "Setup-ClaudeGuard.ps1", "Open-Claude.cmd"):
        assert command in en and command in zh
    assert "README.md#ai-switcher-lite中文" in legacy_zh
    assert "Setup-ClaudeGuard.ps1" in agents
    assert "AI_Switcher_Lite_FlClashOnly" not in en
    assert "AI_Switcher_Lite_FlClashOnly" not in zh
    assert "AI_Switcher_Lite_FlClashOnly" not in agents
