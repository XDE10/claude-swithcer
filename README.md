# AI Switcher Lite — Native Windows Candidate

> **Status: NOT RELEASED. Do not replace the installed version based on this repository alone.**

This repository records the review status of the native C++ candidate supplied on 2026-11-07. It is not evidence that the candidate has passed Windows deployment acceptance.

## Intended architecture

- One on-demand native session manager for Claude and Kiro.
- Dedicated local proxy chain: FlClash listener `127.0.0.1:17892` → Lite gateway `127.0.0.1:17891`.
- Process-scoped Windows Filtering Platform (WFP) policy for both clients and their protected process groups.
- An independent native watchdog intended to reapply both emergency WFP locks and terminate the session if the manager is suspended or stops making progress.
- No always-running Python or PowerShell manager, tray process, or permanent polling service in the intended native runtime.

## Current evidence (2026-11-07 package review)

- Python/static test suite in the supplied archive: **28 passed, 1 skipped** on the review host.
- The skipped test is Windows-only and exercises native watchdog integration.
- The supplied `reports/native-wfp-regression.log` records 17 isolated WFP checks passing for each of Claude and Kiro. This is historical evidence, not a fresh test performed by this review.
- A prior migration report records `CUTOVER_FAILED` at `VERIFY_LISTENER_OWNER` because port 17892 was not owned by the expected FlClash controller process; rollback was reported as restored.
- No verified post-acceptance log, installed executable hash, or successful version-replacement record was present in the supplied materials.

## Release blockers

1. Run native acceptance on the target Windows 11 machine as Administrator and preserve the complete report.
2. Verify candidate and watchdog executable hashes against reproducible build outputs.
3. Verify the watchdog by suspending the entire manager process, then confirm both WFP locks are restored before protected clients are terminated.
4. Verify FlClash listener ownership and actual proxy egress; test FlClash stopped, paused, DIRECT mode, node changes, and controller/DNS failure.
5. Test actual Claude/Kiro executables and descendants for direct IPv4, IPv6, UDP, DNS, and non-approved loopback bypass.
6. Measure combined resident working set during simultaneous Claude + Kiro operation; target is strictly below 20,000,000 bytes.
7. Test repeated startup/shutdown, reboot recovery, UAC denial, crash recovery, and rollback.
8. Only after all required tests pass, replace the installed version and record the installed binary SHA-256.

## Security and repository hygiene

Never commit `private/config.json`, machine-specific manifests, logs containing local paths, runtime state, access tokens, controller secrets, or prebuilt executables of unknown provenance. Create `private/config.json` locally from a reviewed template and keep it out of version control.

A passing unit test, a passing isolated WFP probe, and a successful native Windows end-to-end acceptance are three different levels of evidence. Do not describe the candidate as deployed or leak-proof until the final level has been completed and reviewed.
