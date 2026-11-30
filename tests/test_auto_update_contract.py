"""Source contracts for the non-resident, fail-closed startup preflight and setup scripts."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = (ROOT / "windows/Lite-Hidden-TaskHost.vbs").read_text(encoding="utf-8-sig")
RECONCILER = (ROOT / "windows/Auto-Reconcile.ps1").read_text(encoding="utf-8-sig")
WFP_CONTROL = (ROOT / "windows/Wfp-Control.ps1").read_text(encoding="utf-8-sig")
SETUP = (ROOT / "windows/Setup-ClaudeGuard.ps1").read_text(encoding="utf-8-sig")


def test_preflight_is_synchronous_before_native_launch():
    assert "Auto-Reconcile.ps1" in HOST
    assert "shell.Run(command, 0, True)" in HOST
    assert "WScript.Quit rc" in HOST
    assert "AISLiteNative.exe" not in HOST
    assert RECONCILER.index("READY_LOCKED") < RECONCILER.index("Start-Process -FilePath $nativeExe")
    assert "Global\\AISLiteNative-AutoReconcile" in RECONCILER


def test_reconciler_does_not_bypass_protection():
    assert "Get-AppxPackage -Name Claude" in RECONCILER
    assert "PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'" in RECONCILER
    assert "Read-Rows" in RECONCILER
    assert "Manifest $scope.manifest (Exes $claudeRoot) $packageSid" in RECONCILER
    assert "Wfp $scope @('lock',$scope.manifest,'17891')" in RECONCILER
    assert "Wfp $scope @('install',$scope.manifest,'17891')" in RECONCILER
    assert "READY_LOCKED" in RECONCILER
    assert "ACTIVE_SESSION_UNCHANGED" in RECONCILER
    assert "exit 1" in RECONCILER
    assert "Wfp $scope @('unlock')" not in RECONCILER
    assert "KiroCrew" not in RECONCILER
    assert "kiro_ipc" not in RECONCILER


def test_setup_script_allows_battery_and_has_no_hardcoded_user_paths():
    assert "-AllowStartIfOnBatteries" in SETUP
    assert "-DontStopIfGoingOnBatteries" in SETUP
    assert "Split-Path -Parent $PSScriptRoot" in SETUP
    assert "AI_Switcher_Lite_FlClashOnly" not in SETUP
    assert "C:\\Users\\" not in SETUP
    assert "D:\\AI-Switcher" not in SETUP


def test_manifest_parsers_allow_spaces_but_require_tab_delimiters():
    assert "'^[ps]\\s\\S+$'" not in RECONCILER
    assert "'^[ps]\\t\\S+'" not in WFP_CONTROL
    assert "$line[1] -ne [char]9" in RECONCILER
    assert "$line[1] -ne [char]9" in WFP_CONTROL
    assert "IsPathRooted($value)" in RECONCILER
    assert "IsPathRooted($value)" in WFP_CONTROL


def test_package_sid_is_deterministic_and_reconciled():
    api = "DeriveAppContainerSidFromAppContainerName"
    assert api in SETUP and api in RECONCILER
    assert "AppContainer\\Mappings" not in SETUP
    assert "$rows.Add('s' + $tab + $sid)" in SETUP
    assert "if ($sid)" not in SETUP
    assert "Assert-ManifestPackageSid $manifestPath (Resolve-AppContainerSid 'Claude_pzs8sxrjxfjjc')" in SETUP
    start = RECONCILER.index("function Manifest")
    manifest = RECONCILER[start:RECONCILER.index("\ntry {", start)]
    assert "StartsWith('p'+[char]9)" in manifest
    assert "('s'+[char]9+$canonicalSid)" in manifest
    resolve = RECONCILER.index("$packageSid=Resolve-AppContainerSid 'Claude_pzs8sxrjxfjjc'")
    active = RECONCILER.index("$activeNative=@(Get-Process AISLiteNative")
    validate = RECONCILER.index("Assert-ManifestPackageSid $scope.manifest $packageSid")
    active_ready = RECONCILER.index("$report.status='ACTIVE_SESSION_UNCHANGED'")
    launch = RECONCILER.index("Start-Process -FilePath $nativeExe")
    assert resolve < active and validate < active_ready < launch
    assert (SETUP.index("$sid = Resolve-AppContainerSid $claude.PackageFamilyName") <
            SETUP.rindex("Invoke-RuntimeMaintenance {"))


def test_elevated_task_targets_only_the_protected_install():
    assert "$root = Get-ProtectedRuntimeRoot" in SETUP
    assert "$hostScript = Join-Path $root" in SETUP
    assert "-WorkingDirectory $root" in SETUP
    registration = SETUP[SETUP.index("function Register-ProtectedTask"):SETUP.index("function Resolve-ClaudePackage")]
    assert "$sourceRoot" not in registration
    assert registration.index("$settings.Enabled = $false") < registration.index("Register-ScheduledTask")
    assert registration.index("SetSecurityDescriptor") < registration.index("Enable-ScheduledTask")
    deployment = SETUP[SETUP.rindex("Invoke-RuntimeMaintenance {"):]
    assert deployment.index("Assert-InstalledRuntime") < deployment.index("-Mode Lock -Apply")
    assert deployment.index("-Mode Lock -Apply") < deployment.index("Register-ProtectedTask")
