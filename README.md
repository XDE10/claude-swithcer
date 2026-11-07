# AI Switcher Lite — Native Windows candidate

**Release state: NOT APPROVED FOR PRODUCTION REPLACEMENT.**

This repository contains the reviewed native candidate and its source-level hardening patch. It is intended to continue the user's existing `AI_Switcher_Lite_FlClashOnly` project, not to recreate the old Python/PowerShell resident architecture.

## Non-negotiable requirements

- One native C++ session manager for Claude and Kiro.
- No resident Python process and no resident PowerShell session manager.
- FlClash remains the only external proxy provider. The native gateway accepts local client proxy traffic on `127.0.0.1:17891` and forwards only to the approved FlClash listener on `127.0.0.1:17892`.
- Existing WFP protections remain in force. The native manager must not unlock either application until the local gateway, FlClash controller, egress checks, and independent watchdog are healthy.
- If the manager hangs or is suspended after the network is unlocked, the independent watchdog must reapply both WFP locks before terminating the manager and its protected process jobs.
- Combined Lite working set must remain strictly below 20,000,000 bytes during simultaneous Claude + Kiro operation.

## Protected automatic updates for Claude and Kiro (review candidate)

The original scheduled-task shortcuts stay unchanged. The native task host
now runs one **short-lived** Windows PowerShell 5.1 startup preflight that
creates the existing C++ native manager under the same cross-task mutex. It does not stay resident.

On each protected launch, the preflight discovers the registered Claude Store
package and current per-user Kiro installation, restores the SHA-pinned
Kiro `kiro_ipc.py` / `_kiro_guard_ipc.pth` pair if the installer replaced
its Python environment, reconciles both executable-identity WFP manifests,
and checks both locked/base filter counts **before** the native manager may
start. It refuses to run if discovery, IPC integrity or WFP reconciliation
fails. It does not unlock WFP or launch either app directly.

Install this integration **once** from an elevated PowerShell after syncing
the reviewed branch, with both clients and Lite native processes closed:

```powershell
& 'D:\AI-Switcher\claude-swithcer\windows\Install-AutoUpdate.ps1'
```

This deploys only the startup host, reconciler and pinned IPC source into
`D:\AI-Switcher\AI_Switcher_Lite_FlClashOnly`, keeping backups under its
`backups/auto-update-installer/` directory. It does **not** replace installed
native EXEs or weaken WFP. Every protected startup writes a status report in
`reports/auto-update/latest.txt` and dated JSON records. If Kiro's package
layout or Claude's package identity changes unexpectedly, startup fails closed
instead of guessing paths. Existing active native sessions are not rewritten.

**Verification boundary:** PowerShell 5.1 syntax and source-contract tests run
in GitHub Actions. Live Windows package discovery, actual WFP filter changes,
DNS/DoH/IPv6 leak testing, and <20,000,000-byte combined working set still
require on-device acceptance. Do not call the updater production-approved
until those checks have passed.

## What the supplied 2026-11-07 package actually proves

- Original archive baseline: `python -m pytest -q` yielded **28 passed, 1 skipped**.
- After this review's new source-contract tests and hardening patch: **38 passed, 1 skipped** on the review host. The skipped case is Windows-only watchdog integration.
- The archived WFP report records 17 isolated checks for each application's copied rules. This is historical evidence, not a fresh test performed by this repository review.
- The session transcript reports a 19.73 MB Lite working-set peak in a prior WFP regression run. That is not proof of the candidate's simultaneous Claude + Kiro peak.
- The archive's migration report records `CUTOVER_FAILED` at `VERIFY_LISTENER_OWNER` for port 17892 and reports rollback restored.
- The archive does not contain a final successful native-acceptance report proving candidate replacement.

## Updating from GitHub (no ZIP download)

The full sanitized source tree is committed to branch `directory-root-ai-switcher-2026-11-07` of
`https://github.com/XDE10/claude-swithcer`.

Clone or fast-forward the branch into a **separate sibling checkout**, then run
`windows/OneClick-Prepare.ps1 -ProjectRoot D:\AI-Switcher\AI_Switcher_Lite_FlClashOnly`.
This verifies the source manifest, preserves backup copies in the existing project's
`backups/`, uses a temporary internal ZIP solely to reuse transactional source
validation, and builds **staged** native candidates. No ZIP is downloaded and no
installed EXE or WFP rule is replaced by this step. See `docs/GITHUB_ONE_TIME.md`. The current layout uses `D:\AI-Switcher\AI_Switcher_Lite_FlClashOnly\` as production and `D:\AI-Switcher\claude-swithcer\` as the sibling checkout. Existing scheduled tasks and WFP manifests must be migrated and verified before running the updater at the new path.

The source-applying helper `Apply-NativeHardening.ps1` remains in the repository
for offline testing and archive-based recovery, but is no longer the default
user workflow.

## Native hardening applied in this review

1. The watchdog now uses the short 8-second stale-heartbeat deadline in `ACTIVE`, `CLOSING`, and recovery phases. Only pre-unlock `STARTUP` keeps the 90-second grace.
2. The manager transitions the watchdog to `ACTIVE` immediately before the first WFP unlock, so a hang during partial unlock is covered by the short deadline.
3. The watchdog reapplies both WFP locks before terminating the manager. The manager's job-object lifetime then terminates protected client process groups.
4. The acceptance script records manager/watchdog hashes, requires an actual Kiro window as well as the Kiro gateway listener, and uses process lifetime high-water data in addition to sampled working-set totals.
5. Platform-independent source-contract tests guard these ordering requirements.

## Explicitly unverified / release blockers

- **Windows DNS Client delegation is not yet verified:** app-scoped WFP tests do not prove that the Windows DNS Client service cannot send DNS outside FlClash. FlClash's current `strict-route` / DNS interception behavior must be tested on the target host. Do not claim DNS leak prevention until a Windows-level capture or equivalent evidence verifies it.
- External IPv6 egress and DNS-over-HTTPS behavior.
- Whole-manager suspension test against the real installed WFP helper binaries.
- Real simultaneous Claude + Kiro window/gateway startup and measured peak working set.
- Final replacement, post-reboot behavior, and rollback on the target Windows machine.
- The archive's WFP helper executables were copied from the user's installation; they are not reproducible from the source files included in the archive.

## Important package hygiene

Do not commit `private/config.json`, process manifests, machine-specific paths, controller credentials, runtime state, reports/logs, or prebuilt EXEs. The uploaded archive contained a live FlClash controller secret; rotate that secret locally and regenerate `private/config.json` before the next deployment attempt.

Legacy Python/PowerShell files in the supplied archive must be treated as historical tooling, not as the native runtime. `windows/Start-Lite.ps1` is explicitly not the approved native session entry point. The current task host `windows/Lite-Hidden-TaskHost.vbs` invokes the one-shot fail-closed reconciler, which creates `bin/AISLiteNative.exe` under the startup mutex.

## Current verdict

**Candidate source hardening is ready for review; production replacement is not approved.** The previous Windows acceptance attempt stopped at the interactive administrator prompt. No completed acceptance log or final installed binary hash was provided. Do not infer that the new manager was installed.

## Repository and release policy

The complete sanitized source is in the GitHub review branch. `main` remains a
non-release baseline while Windows native acceptance, DNS Client delegated DNS,
DoH, external IPv6, recovery, and the strict 20,000,000-byte **combined** Lite
working-set gate remain unresolved. The current scripted acceptance always
restores previous binaries and does not authorize production promotion.

The GitHub version is the canonical source. `Publish-ReviewedSource.ps1` is kept
only as a legacy recovery helper; you should not need to download any ZIP.
