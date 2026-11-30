# AI Switcher Lite (Claude Desktop + FlClash + WFP)

**English** | [简体中文](README.zh-CN.md)

A lightweight, **fail-closed** Windows native C++ network gate for **Claude Desktop (Microsoft Store)** backed by **FlClash** and **Windows Filtering Platform (WFP)**.

It guarantees that Claude Desktop can only reach the internet through your single approved fixed exit IP—with zero resident Python/PowerShell processes, an independent 4 KB watchdog, and automatic recovery when Store updates bump Claude's install path.

> **AI Agents:** Read [`AGENTS.md`](AGENTS.md) for automated build, deployment, FlClash wiring, and security invariants.

---

## How It Works

```text
Open-Claude.cmd / Start Menu
  └─ Scheduled Task (\AISLite-Protected-Claude, elevated, battery-safe)
       └─ %ProgramFiles%\AISLite\windows\Lite-Hidden-TaskHost.vbs
            └─ %ProgramFiles%\AISLite\windows\Auto-Reconcile.ps1 (one-shot: refresh Store Claude manifest + verify WFP lock)
                 └─ %ProgramFiles%\AISLite\bin\AISLiteNative.exe (native C++ session manager & loopback gateway)
                      ├─ 127.0.0.1:17891 ──► FlClash dedicated listener 127.0.0.1:17892 ──► Approved fixed node
                      ├─ Independent watchdog: bin/AISLiteWatchdog.exe (re-locks WFP within 8s if manager hangs)
                      └─ Job Object (KILL_ON_JOB_CLOSE) hosting Claude Desktop (--proxy-server=http://127.0.0.1:17891)
```

### Security Guarantees
- **Fail-closed WFP kernel lock:** While idle or on any health-check failure, WFP blocks all IPv4/IPv6 egress for Claude executables and its AppContainer SID. When active, WFP permits **only** TCP loopback to `127.0.0.1:17891`.
- **Four-stage pre-unlock verification:** Before unlocking WFP, `AISLiteNative.exe` verifies (1) no conflicting legacy tasks, (2) exact `listeners` entry `ai-switcher-lite-in` (`127.0.0.1:17892`, `udp: false`) in FlClash's active `config.yaml`, (3) FlClash controller API (`mode=rule`, `ipv6=false`, TUN + `auto-route` + `any:53` DNS hijack, concrete outbound node), and (4) dual-endpoint egress IP check (`api.ipify.org` and `ipinfo.io/ip`) matching `approved_ip`.
- **Continuous monitoring + 8s watchdog failover:** Re-checks controller every 1s (7s lease) and egress IP every 15s (35s lease). If the manager crashes or freezes, `AISLiteWatchdog.exe` reapplies the WFP lock **before** terminating the manager and its Job Object.
- **Administrator-owned elevated runtime:** Setup copies the task host, reconciler, manager, watchdog, helper, and mutable state into `%ProgramFiles%\AISLite`, removes inherited write access, constrains owner rights, rejects reparse points, and gives the task user read/execute-only task permissions. The writable source checkout is never task-reached.

---

## Directory Layout

The repository remains a flat source/build tree. Elevated setup deploys the complete task-reached runtime separately under `%ProgramFiles%\AISLite`; local source secrets and build outputs remain excluded by `.gitignore`.

```text
.
├── Open-Claude.cmd                  # Launch protected Claude via scheduled task
├── config.example.json              # Sanitized config template (copy via Setup-ClaudeGuard.ps1)
├── AGENTS.md                        # Automated deployment & invariant guide for AI agents
├── native/                          # C++20 / C source (session, policy, guard, watchdog, wfp_guard)
├── windows/
│   ├── Setup-ClaudeGuard.ps1        # Protected runtime deployment & task setup (Administrator)
│   ├── Build-Native.ps1             # MinGW-w64 build script
│   ├── Auto-Reconcile.ps1           # Startup Store-package discovery & WFP lock verifier
│   ├── Lite-Hidden-TaskHost.vbs     # Hidden task scheduler wrapper
│   ├── Launch-Protected-Claude.vbs  # Silent launcher wrapper
│   ├── Wfp-Control.ps1              # Manual WFP inspect / lock / open utility
│   └── Verify-NativeTasks.ps1       # Verifies runtime/task ACLs, wiring & no resident script managers
├── tests/                           # Contract tests, PowerShell function tests, watchdog test
├── bin/                             # [gitignored] Built EXEs: AISLiteNative, AISLiteWatchdog, wfp_guard
├── private/                         # [gitignored] Local config.json & claude-manifest.txt
└── logs/                            # [gitignored] Runtime log (native-lite.log)
```

---

## Quick Start (Windows)

### Prerequisites
- Windows 10/11 with **Claude Desktop (Microsoft Store)** installed (`Claude_pzs8sxrjxfjjc`).
- **FlClash** running in `Rule` mode with **TUN enabled**, **IPv6 disabled**, and `external-controller` on `127.0.0.1:9090`.
- **MinGW-w64** (`g++.exe` / `gcc.exe` on `PATH`) to compile the native binaries.

### 1. Clone & Build Native Binaries
```powershell
git clone https://github.com/XDE10/claude-swithcer.git AI-Switcher
cd AI-Switcher

# First-time build including wfp_guard.exe:
.\windows\Build-Native.ps1 -Install -BuildWfpGuard
```
> **Important:** `native/guard.hpp`, `windows/Auto-Reconcile.ps1`, and `windows/Wfp-Control.ps1` verify the SHA-256 hash of `bin/wfp_guard.exe`. If you compile `wfp_guard.exe` yourself, update that pinned SHA-256 in those three files, then rebuild `AISLiteNative.exe`:
> ```powershell
> .\windows\Build-Native.ps1 -Install
> ```

### 2. Configure FlClash Dedicated Listener (`127.0.0.1:17892`)
In FlClash, bind a **Script Overwrite** to your active subscription that pins a concrete outbound node (not a `select`/`url-test`/`fallback` group) and exposes `ai-switcher-lite-in` on `127.0.0.1:17892`:

```javascript
function main(config) {
  // Replace "YOUR-CONCRETE-NODE" with an exact concrete node name from your subscription,
  // or inject a fixed concrete outbound node named "AIS-Approved-IP".
  config.listeners = (Array.isArray(config.listeners) ? config.listeners : [])
    .filter(x => x && x.name !== "ai-switcher-lite-in");
  config.listeners.push({
    name: "ai-switcher-lite-in",
    type: "mixed",
    listen: "127.0.0.1",
    port: 17892,
    udp: false,
    proxy: "AIS-Approved-IP"
  });
  return config;
}
```
> **Tip:** FlClash binds script overwrites **per subscription profile**. Whenever you add or switch to a new subscription in FlClash, select this override script for that profile as well.

### 3. One-Click Setup (Administrator PowerShell)
Run in an **Administrator** PowerShell window from the repo root:
```powershell
.\windows\Setup-ClaudeGuard.ps1 `
  -ApprovedIp "YOUR_FIXED_EXIT_IPV4" `
  -ApprovedNode "AIS-Approved-IP" `
  -ControllerSecret "YOUR_CONTROLLER_SECRET"
```
This automatically:
1. Detects Store Claude Desktop and generates `private/config.json` + `private/claude-manifest.txt`.
2. Copies the complete runtime and state to administrator-owned `%ProgramFiles%\AISLite` and verifies its ACLs.
3. Installs the fail-closed WFP lock and base filters.
4. Registers `\AISLite-Protected-Claude` against the protected runtime with a read/execute-only user task ACL (elevated, **allowed on battery power**).
5. Runs the protected `AISLiteNative.exe --audit` to verify FlClash, TUN, listener, and exit IP.

### 4. Launch Claude
Double-click `Open-Claude.cmd` (or trigger `\AISLite-Protected-Claude` from a Start Menu shortcut).

---

## Common Commands

```powershell
# Preflight audit without launching Claude
& "$env:ProgramFiles\AISLite\bin\AISLiteNative.exe" --audit

# Inspect WFP filter counts (read-only)
.\windows\Wfp-Control.ps1 -Mode Inspect -Root "$env:ProgramFiles\AISLite"

# Redeploy rebuilt artifacts and refresh the protected task (Administrator)
.\windows\Setup-ClaudeGuard.ps1 -UpdateTaskOnly

# Run unit & contract tests
python -m pytest -q
.\tests\Test-AutoReconcile-Functions.ps1
```

---

## Security & Privacy Notes
- Never commit `private/`, `logs/`, `reports/`, `backups/`, or `bin/*.exe`.
- App-scoped WFP rules block direct app egress, while system DNS delegation relies on FlClash TUN (`auto-route` + `dns-hijack: any:53`). Keep TUN enabled and verify DNS behavior on your own network if you require strict DNS leak guarantees.
