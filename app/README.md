# Legacy Python gate (not part of the native runtime)

These modules remain only for historical reference and regression comparison. The current native task host (`windows/Lite-Hidden-TaskHost.vbs`) launches `bin/AISLiteNative.exe` directly. Do not register `Start-Lite.ps1` or `Lite-Task-Runner.ps1` as a running session manager. No Python process should remain during a normal Lite session.
