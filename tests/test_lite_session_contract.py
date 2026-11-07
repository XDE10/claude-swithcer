"""Static safety contracts for the candidate PowerShell session launcher.

These assertions do NOT exercise Win32 WFP, scheduled-task migration, or live
Windows process semantics. Native Windows acceptance remains mandatory.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / 'legacy' / 'Start-Lite.ps1'
WFP = ROOT / 'windows' / 'Wfp-Control.ps1'


class SessionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = LAUNCHER.read_text(encoding='utf-8-sig')
        cls.wfp = WFP.read_text(encoding='utf-8-sig')

    def test_python311_direct_executable_fallback(self):
        self.assertIn('function Find-Python311', self.src)
        self.assertNotIn('Get-Command py.exe', self.src)

    def test_two_clients_one_mutex_and_request_queue(self):
        for marker in ('Global\\AI_Switcher_Lite_', 'function Send-Request',
                       'function Consume-Requests', 'Start-ManagedClient $Client'):
            self.assertIn(marker, self.src)

    def test_wfp_shared_and_locked_before_shutdown(self):
        self.assertIn("Invoke-ElevatedWfp 'Open'", self.src)
        self.assertIn("Invoke-ElevatedWfp 'Lock'", self.src)
        self.assertIn('if($locked){', self.src)
        self.assertIn("-Apply", self.src)

    def test_configured_app_must_match_wfp_manifest(self):
        self.assertIn('not covered by its WFP identity manifest', self.src)
        self.assertIn("$result['Claude'].Contains([string]$info.claude_exe)", self.src)
        self.assertIn("$result['Kiro'].Contains([string]$info.kiro_exe)", self.src)
        self.assertNotIn("$null=$result['Claude'].Add([string]$info.claude_exe)", self.src)

    def test_read_only_audit_is_before_wfp_and_legacy_abort(self):
        self.assertLess(self.src.index('if($AuditOnly){'),
                        self.src.index("if($enabled.Count){throw"))
        self.assertIn('function Get-LegacyEnabled', self.src)

    def test_no_pid_param_shadowing_read_only_automatic_variable(self):
        self.assertNotRegex(self.src, r'\[int\]\$pid(?:[,)\s]|$)')
        self.assertIn('[int]$targetProcessId', self.src)

    def test_wfp_helper_requires_apply_to_mutate(self):
        self.assertIn("if(-not $Apply){throw", self.wfp)
        self.assertIn('Get-ScheduledTask', self.wfp)

    def test_monitoring_process_identity_is_creation_bound(self):
        self.assertIn('CreationDate', self.src)
        self.assertIn('$known[$pidText] -eq [string]$p.CreationDate', self.src)


if __name__ == '__main__':
    unittest.main()
