# Legacy launcher — do not run

`Start-Lite.ps1` is retained solely because the legacy Python/PowerShell contract tests refer to it. It is not the current session manager and must not be registered as a scheduled task or used to launch Claude/Kiro. The active native task host launches `bin/AISLiteNative.exe` directly.

This copy has no machine-specific `D:\Python\Python311` interpreter path. It is excluded from the active `windows/` runtime directory. Do not restore it to the active path.
