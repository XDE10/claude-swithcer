"""Static regression guards for the native failover ordering and repo hygiene contracts."""
import re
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


def test_controller_accepts_only_reviewed_concrete_outbounds():
    source = (ROOT / "native/policy.hpp").read_text(encoding="utf-8")
    controller = source[source.index("inline void verifyController"):source.index("inline void verifyEgress")]
    allowlist = controller.split("concreteTypesV1{", 1)[1].split("};", 1)[0]
    allowed_types = set(re.findall(r'"([^"]+)"', allowlist))
    assert allowed_types == {
        "ANYTLS", "HTTP", "HYSTERIA", "HYSTERIA2", "MASQUE", "MIERU", "SHADOWSOCKS",
        "SHADOWSOCKSR", "SNELL", "SOCKS5", "SSH", "TROJAN", "TUIC", "VLESS", "VMESS",
        "WIREGUARD",
    }
    for policy_type in (
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "SELECTOR", "URLTEST",
        "FALLBACK", "LOADBALANCE", "RELAY", "SMART", "DNS",
    ):
        assert f'"{policy_type}"' not in allowlist
    assert "std::toupper" in controller
    assert "concreteTypesV1.contains(type)" in controller
    assert '!node.contains("all") && !node.contains("now")' in controller
    assert 'node.at("name").get<std::string>() == settings.node' in controller
    assert "prohibited" not in controller


def test_build_script_builds_native_binaries_and_logs():
    source = (ROOT / "windows/Build-Native.ps1").read_text(encoding="utf-8-sig")
    assert "AISLiteNative" in source
    assert "AISLiteWatchdog" in source
    assert "-luuid" in source
    assert "Start-Transcript" in source


def test_controller_authenticates_listener_before_sending_bearer_token():
    policy = (ROOT / "native/policy.hpp").read_text(encoding="utf-8")
    setup = (ROOT / "windows/Setup-ClaudeGuard.ps1").read_text(encoding="utf-8-sig")
    verifier = policy[policy.index("inline void verifyController("):policy.index("inline void verifyEgress(")]
    identity = policy[policy.index("inline void verifyControllerProcess("):policy.index("inline void requirePinnedController(")]
    pinning = policy[policy.index("inline void requirePinnedController("):policy.index("inline void verifyController(")]
    assert 'config.at("flclash_exe")' in policy
    assert 'config.at("flclash_sha256")' in policy
    assert 'config.at("flclash_service")' in policy
    assert 'config.at("task_user_sid")' in policy
    assert "QueryFullProcessImageNameW" in identity
    assert "sameTokenUser(processToken.value, settings.taskUserSid)" in identity
    assert "ProcessIdToSessionId" in identity
    assert "sameTokenUser(processToken.value, systemSid)" in identity
    assert "sha256File(fs::path(image), 128 * 1024 * 1024) == settings.flclashHash" in identity
    assert "WaitForSingleObject(process, 0) == WAIT_TIMEOUT" in pinning
    assert "listenerOwner(settings.controller) == owner" in pinning
    assert "listenerOwner(17892) == owner" in pinning
    transport = policy[policy.index("inline std::string getController("):policy.index("inline void verifyController(")]
    assert verifier.index("verifyControllerProcess") < verifier.index("getController")
    assert transport.index("requirePinnedController") < transport.index("controllerConnectionOwnedBy")
    assert transport.index("controllerConnectionOwnedBy") < transport.index("Authorization: Bearer")
    assert "row.dwOwningPid == owner" in policy
    assert "Get-FileHash -LiteralPath $image.FullName" in setup
    assert "FlClashHelperService" in setup
    assert "$service.ProcessId -ne $processInfo.ParentProcessId" in setup
    assert "GetOwnerSid" in setup
    assert setup.index("Resolve-FlClashIdentity $ControllerPort") < setup.index("$cfgObj = [ordered]@{")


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
    launch = source[source.index("static void runClaudeLauncher("):source.index("static void startApp(")]
    assert session.index("loadDesktopToken(shell, desktop)") < session.index('scope.call(L"unlock")')
    assert "GetShellWindow()" in source and "TokenElevationTypeLimited" in source
    assert "TokenLinkedToken" not in source
    assert "requireDesktopToken(token.value, elevated.value)" in source
    assert "SECURITY_MANDATORY_HIGH_RID" in source
    assert "WinBuiltinAdministratorsSid" in source and "TokenPrivileges" in source
    assert "packagedChild && type == TokenElevationTypeDefault" in source
    assert launch.index("launcher parent is not elevated") < launch.index("CreateProcessW(nullptr, command.data()")
    assert "PROC_THREAD_ATTRIBUTE_PARENT_PROCESS" in source
    assert "requireDesktopToken(brokerToken.value, desktop)" in source
    assert "GetNamedPipeClientProcessId" in source and "GetNamedPipeServerProcessId" in launch
    assert "GetPackageFamilyName(child" in source
    assert "Microsoft/WindowsApps/claude-desktop.exe" in source
    assert "CREATE_SUSPENDED, nullptr, directory" in launch
    assert launch.index("requireDesktopToken(actual.value, desktop.value, true)") < launch.index("AssignProcessToJobObject")
    assert launch.index("requireClaudeIdentity(child.value, path)") < launch.index("AssignProcessToJobObject")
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
    assert "[简体中文](#ai-switcher-lite中文) · [English](#ai-switcher-lite)" in readme
    zh, en = readme.split("\n# AI Switcher Lite\n", 1)
    for command in ("Build-Native.ps1", "Setup-ClaudeGuard.ps1", "Open-Claude.cmd"):
        assert command in en and command in zh
    assert "README.md#ai-switcher-lite中文" in legacy_zh
    assert "[acceptance commit]" in zh and "[acceptance commit]" in en
    assert "Setup-ClaudeGuard.ps1" in agents
    assert "AI_Switcher_Lite_FlClashOnly" not in en
    assert "AI_Switcher_Lite_FlClashOnly" not in zh
    assert "AI_Switcher_Lite_FlClashOnly" not in agents
