# Legacy launcher quarantine

The supplied archive mixed the native candidate with earlier Python/PowerShell launch paths. The native runtime entry point is:

`Open-Claude.cmd` / `Open-Kiro.cmd` → existing `AISLite-Protected-*` scheduled task → `windows/Lite-Hidden-TaskHost.vbs` → `bin/AISLiteNative.exe`.

`legacy/Start-Lite.ps1` is retained only as a historical source fixture for its old contract tests. It is not the current session manager and must not be registered as a scheduled task or used to launch Claude/Kiro.

The following old deployment scripts are excluded from this sanitized package because they invoke the superseded resident design or contain machine-specific paths:

- `Lite-Task-Runner.ps1`
- `Lite-Hidden-TaskHost.rollback.vbs`
- `Initialize-Lite.ps1`
- `Configure-Lite.ps1`
- `Inspect-Lite.ps1`
- `Test-SessionReadiness.ps1`
- `Test-Windows.ps1`
- `Prepare-Listener.ps1`
- `Update-PrivateConfig.ps1`

The `app/` Python modules and tests are retained only for historical regression comparison. They are not used by the native scheduled-task host. No Python process should remain during a normal Lite session.

This quarantine is a source-package decision. It does not modify the user's local Windows scheduled tasks or files under `D:\`.
