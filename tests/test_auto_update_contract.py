"""Source contracts for the non-resident, fail-closed update preflight.

These checks do not replace live Windows WFP and startup acceptance.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = (ROOT / "windows/Lite-Hidden-TaskHost.vbs").read_text(encoding="utf-8-sig")
RECONCILER = (ROOT / "windows/Auto-Reconcile.ps1").read_text(encoding="utf-8-sig")
INSTALLER = (ROOT / "windows/Install-AutoUpdate.ps1").read_text(encoding="utf-8-sig")
WFP_CONTROL = (ROOT / "windows/Wfp-Control.ps1").read_text(encoding="utf-8-sig")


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
    assert "Manifest $scopes[0].manifest" in RECONCILER
    assert "Manifest $scopes[1].manifest" in RECONCILER
    assert "Wfp $scope @('lock',$scope.manifest,'17891')" in RECONCILER
    assert "Wfp $scope @('install',$scope.manifest,'17891')" in RECONCILER
    assert "READY_LOCKED" in RECONCILER
    assert "ACTIVE_SESSION_UNCHANGED" in RECONCILER
    assert "exit 1" in RECONCILER
    assert "Wfp $scope @('unlock')" not in RECONCILER
    assert "Start-Process -FilePath $kiroExe" not in RECONCILER


def test_kiro_ipc_reinstallation_is_pinned_and_install_local():
    assert "site-packages" in RECONCILER
    assert "_kiro_guard_ipc.pth" in RECONCILER
    assert "'import kiro_ipc'" in RECONCILER
    assert "70d4e92149668048f8c059ed6819783cd13f1f48175f671fd9ee990077e03030" in RECONCILER
    assert "Hash $module" in RECONCILER


def test_installer_leaves_binaries_and_firewall_intact():
    assert "$files=@('windows\Auto-Reconcile.ps1','windows\Wfp-Control.ps1','windows\Lite-Hidden-TaskHost.vbs','windows\Verify-NativeTasks.ps1','app\kiro_ipc.py')" in INSTALLER
    assert "Wfp $scope" not in INSTALLER
    assert "Get-ScheduledTask" in INSTALLER
    assert "Auto-Reconcile.ps1" in INSTALLER
    assert "Copy-Item -LiteralPath $dest -Destination $original" in INSTALLER
    assert "if(Test-Path -LiteralPath $original)" in INSTALLER
    assert "Start-ScheduledTask -TaskName 'AISLite-Protected-Kiro'" in INSTALLER


def test_manifest_parsers_allow_spaces_but_require_tab_delimiters():
    assert "'^[ps]\\s\\S+$'" not in RECONCILER
    assert "'^[ps]\\t\\S+'" not in WFP_CONTROL
    assert "$line[1] -ne [char]9" in RECONCILER
    assert "$line[1] -ne [char]9" in WFP_CONTROL
    assert "IsPathRooted($value)" in RECONCILER
    assert "IsPathRooted($value)" in WFP_CONTROL
