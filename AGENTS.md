# AGENTS.md — AI Agent Guide for AI Switcher Lite

This repository implements a **fail-closed Windows native C++ network gate** for **Microsoft Store Claude Desktop** using **FlClash** (`127.0.0.1:17892`) and **Windows Filtering Platform (WFP)**.

Read this file before making changes or deploying on a user's Windows machine.

---

## 1. Non-Negotiable Security & Runtime Invariants

1. **Never bypass WFP or launch Claude directly.** Claude Desktop must only be launched through the elevated scheduled task `\AISLite-Protected-Claude` → `windows/Lite-Hidden-TaskHost.vbs` → `windows/Auto-Reconcile.ps1` → `bin/AISLiteNative.exe`. Install that chain under the ACL-protected `Program Files\AI Switcher Lite` runtime. Start Claude only with the interactive account’s filtered medium-integrity token and assign it to the Job Object before resuming its thread.
2. **Preserve fail-closed ordering in `native/`:**
   - `native/session.cpp` MUST transition the watchdog to `WATCH_ACTIVE` **before** calling `scope.call(L"unlock")`.
   - `native/watchdog.c` MUST use the short `8000u` ms stale-heartbeat deadline outside `WATCH_STARTUP`, and MUST call `lockScope(&state->scope)` **before** `TerminateProcess(parent, 3)`.
   - `native/policy.hpp` MUST reject non-concrete outbound types (`DIRECT`, `REJECT`, `SELECTOR`, `URLTEST`, `FALLBACK`, `LOADBALANCE`, etc.) and require dual exit-IP confirmation (`api.ipify.org` and `ipinfo.io/ip`).
3. **Never kill or restart the user's running FlClash process blindly.** If you are an AI agent running through the user's FlClash proxy, stopping `FlClash.exe` will sever your own network connection. Ask the user to apply FlClash UI script changes live (FlClash hot-reloads scripts without closing).
4. **Never commit secrets, personal paths, or binaries.** Keep `private/`, `logs/`, `reports/`, `backups/`, and `bin/*.exe` untracked (enforced by `.gitignore`). Never hardcode usernames, drive letters, personal IPs, subscription URLs, or controller tokens in tracked files.
5. **No resident Python or PowerShell session managers.** Only `bin/AISLiteNative.exe` and `bin/AISLiteWatchdog.exe` stay resident during an active Claude session.

---

## 2. Repository Structure

| Path | Tracked? | Purpose |
| :--- | :---: | :--- |
| `native/session.cpp`, `policy.hpp`, `guard.hpp`, `json.hpp` | Yes | Native C++20 loopback gateway (`127.0.0.1:17891` → `17892`) & session manager |
| `native/watchdog.c`, `watchdog.h` | Yes | 4 KB CRT-free independent watchdog (`AISLiteWatchdog.exe`) |
| `native/wfp_guard.cpp` | Yes | WFP kernel filter helper source (`wfp_guard.exe`) |
| `windows/Setup-ClaudeGuard.ps1` | Yes | Installs the protected runtime and scheduled task (Administrator; battery-friendly) |
| `windows/Protected-Runtime.ps1` | Yes | Program Files runtime discovery and ACL verification |
| `windows/Build-Native.ps1` | Yes | MinGW-w64 build script (`-Install`, `-BuildWfpGuard`, `-RunAudit`) |
| `windows/Auto-Reconcile.ps1` | Yes | One-shot startup preflight: discovers Store Claude updates, refreshes manifest, verifies WFP lock |
| `windows/Lite-Hidden-TaskHost.vbs` | Yes | Hidden scheduled-task entrypoint calling `Auto-Reconcile.ps1` |
| `windows/Wfp-Control.ps1` | Yes | Manual WFP `Inspect` / `Lock` / `Open` tool |
| `windows/Verify-NativeTasks.ps1` | Yes | Checks scheduled task registration and absence of legacy resident scripts |
| `tests/` | Yes | Source contracts (`pytest`), PowerShell parser/manifest tests, Windows watchdog test |
| `bin/*.exe` | **No** | Local compiled binaries (`AISLiteNative.exe`, `AISLiteWatchdog.exe`, `wfp_guard.exe`) |
| `private/config.json`, `private/claude-manifest.txt` | **No** | Machine-local configuration & WFP identity manifest |
| `logs/native-lite.log` | **No** | Runtime session & audit error log |

---

## 3. Fast Agent Deployment Playbook (Fresh Windows Machine)

Follow these exact steps when a user asks you to deploy this project from scratch:

1. **Verify prerequisites (read-only):**
   - Check Store Claude Desktop exists: `Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'`.
   - Check MinGW-w64 (`g++.exe`, `gcc.exe`) is on `PATH`.
   - Check FlClash is running in `rule` mode with TUN enabled, `ipv6: false`, and controller listening on `127.0.0.1:9090`.
2. **Build native binaries:**
   - Run `.\windows\Build-Native.ps1 -Install -BuildWfpGuard`.
   - Take the printed SHA-256 of `bin\wfp_guard.exe` and update the pinned lowercase SHA-256 constant in:
     - `native/guard.hpp`
     - `windows/Auto-Reconcile.ps1`
     - `windows/Wfp-Control.ps1`
   - Re-run `.\windows\Build-Native.ps1 -Install` so `AISLiteNative.exe` embeds the updated hash.
3. **Wire FlClash dedicated listener (`127.0.0.1:17892`):**
   - Guide the user to bind a FlClash Script Overwrite on their active profile that adds:
     ```javascript
     listeners: [{
       name: "ai-switcher-lite-in",
       type: "mixed",
       listen: "127.0.0.1",
       port: 17892,
       udp: false,
       proxy: "AIS-Approved-IP" // must be a concrete outbound node, NOT a group
     }]
     ```
   - Verify `127.0.0.1:17892` is listening and returns the user's expected fixed IPv4 on both `https://api.ipify.org` and `https://ipinfo.io/ip`.
4. **Initialize config, WFP rules, and scheduled task (Administrator PowerShell):**
   - Have the user run (or run if elevated):
     ```powershell
     .\windows\Setup-ClaudeGuard.ps1 -ApprovedIp "<EXIT_IPV4>" -ApprovedNode "AIS-Approved-IP" -ControllerSecret "<SECRET>"
     ```
   - Run full setup to migrate an older checkout-based task after the protected session has finished. Use `-UpdateTaskOnly` only to re-register an existing protected Program Files installation.
5. **Verify before finishing:**
   - Run `bin\AISLiteNative.exe --audit` from the installed runtime in an Administrator PowerShell. It must print `NATIVE_PREFLIGHT_OK` (exit code 0).
   - `.\windows\Wfp-Control.ps1 -Mode Inspect` → `locked: True`.
   - `python -m pytest -q` and `.\tests\Test-AutoReconcile-Functions.ps1` → all pass.
   - `git status` → confirm `private/`, `bin/*.exe`, and `logs/` are **not** staged or untracked.

---

## 4. Common Troubleshooting Reference

| Symptom / Log Message (`logs/native-lite.log`) | Root Cause & Fix |
| :--- | :--- |
| `ambiguous listeners section` or `dedicated listener absent` | Active FlClash profile has `listeners: null` (script overwrite wasn't bound after switching subscriptions). Bind the script in FlClash UI. |
| `first exit IP mismatch` / `second exit IP mismatch` | Outbound node on `127.0.0.1:17892` returned a different IP than `private/config.json`'s `approved_ip`. Verify the concrete node or update `approved_ip`. |
| `node is not an approved concrete outbound` | Listener `proxy` points to a group (`Selector`/`URLTest`/`Fallback`) or `DIRECT`. Point it to a concrete node. |
| `FlClash TUN or DNS policy changed` | FlClash is not in `rule` mode, IPv6 is on, TUN/auto-route is off, or `dns-hijack` lacks `any:53`. |
| Task stays `Queued` when clicking launcher | Scheduled task has `DisallowStartIfOnBatteries = True` while on laptop battery. Re-run `.\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly` as Administrator for a protected Program Files installation. |
