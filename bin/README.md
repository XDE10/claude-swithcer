# Native Binaries Directory (`bin/`)

Compiled `.exe` binaries are intentionally ignored by `.gitignore` and never committed to source control.

Required local binaries (built via `.\windows\Build-Native.ps1`):
- `AISLiteNative.exe` — Native C++20 session manager and loopback gateway (`127.0.0.1:17891` → `17892`).
- `AISLiteWatchdog.exe` — Independent 4 KB C watchdog (`native/watchdog.c`).
- `wfp_guard.exe` — Scoped WFP kernel firewall helper (`native/wfp_guard.cpp`), SHA-256 pinned by `AISLiteNative.exe` and `Auto-Reconcile.ps1`.
