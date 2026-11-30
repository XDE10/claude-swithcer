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


def test_task_verifier_checks_native_host_and_handles_comhandler():
    source = (ROOT / "windows/Verify-NativeTasks.ps1").read_text(encoding="utf-8-sig")
    assert r"Lite-Hidden-TaskHost\.vbs" in source
    assert r"bin\AISLiteNative.exe" in source
    assert "projectScopedLegacyManagers" in source
    assert "verifierProcessId = $PID" in source
    assert "$_.ProcessId -ne $PID" in source
    assert "PSObject.Properties[$propertyName]" in source
    assert "Get-ScheduledTaskActionText -Action $_" in source
    assert "$_.Arguments" not in source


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
