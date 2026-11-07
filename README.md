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

## What the supplied 2026-11-07 package actually proves

- Original archive baseline: `python -m pytest -q` yielded **28 passed, 1 skipped**.
- After this review's new source-contract tests and hardening patch: **37 passed, 1 skipped** on the review host. The skipped case is Windows-only watchdog integration.
- The archived WFP report records 17 isolated checks for each application's copied rules. This is historical evidence, not a fresh test performed by this repository review.
- The session transcript reports a 19.73 MB Lite working-set peak in a prior WFP regression run. That is not proof of the candidate's simultaneous Claude + Kiro peak.
- The archive's migration report records `CUTOVER_FAILED` at `VERIFY_LISTENER_OWNER` for port 17892 and reports rollback restored.
- The archive does not contain a final successful native-acceptance report proving candidate replacement.

## Applying the source package to the existing D: project

The ZIP includes `Apply-NativeHardening.ps1`. It checks that both protected scheduled tasks point to the native VBS host, refuses to run while the protected apps or Lite processes are active, verifies every archive file against `SOURCE_MANIFEST.json`, backs up changed files under the project `backups/` directory, and quarantines old active-path PowerShell launchers. It does **not** replace binaries or modify WFP.

The script's default target is the requested `D:\\AIS_Lite_Review\\AI_Switcher_Lite_FlClashOnly` directory. See `README-简版.txt` for the one-command apply procedure.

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

Legacy Python/PowerShell files in the supplied archive must be treated as historical tooling, not as the native runtime. `windows/Start-Lite.ps1` is explicitly not the approved native session entry point. The current native task host is `windows/Lite-Hidden-TaskHost.vbs`, which launches `bin/AISLiteNative.exe` directly.

## Current verdict

**Candidate source hardening is ready for review; production replacement is not approved.** The previous Windows acceptance attempt stopped at the interactive administrator prompt. No completed acceptance log or final installed binary hash was provided. Do not infer that the new manager was installed.

## Publish complete reviewed source to GitHub

The GitHub PR initially contained the compressed review patch, not the complete source tree.
`Publish-ReviewedSource.ps1` uses **only the SHA-256-verified source ZIP**, clones the predefined `native-hardening-2026-11-07` branch into an isolated `runtime/` checkout, stages only source files named in the source manifest, and pushes the commit without force. It does not read `private/`, the live project configuration, or the installed binaries. See `README-简版.txt`. GitHub authentication must be available on the Windows host.

`PACKAGE_MANIFEST.json` from the original archive was intentionally removed because it described stale/excluded private and binary artifacts; use `SOURCE_MANIFEST.json` for this candidate.

## Acceptance does not silently promote an unverified candidate

`tests/Run-NativeAcceptance.ps1` stages candidates, exercises the native checks, and **always restores** the previous binaries while DNS delegation, external IPv6 and DoH acceptance are unresolved. A passing pre-acceptance log is not deployment approval. Do not manually copy staged EXEs into production as a shortcut.

