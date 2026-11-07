# Review and verification status — 2026-11-07

## Input examined

`AI_Switcher_Lite_FlClashOnly(1).zip`, 97 archive entries.

The archive mixes artifacts from different implementation generations:
- Native C++ sources and native executables (`AISLiteNative`, `AISLiteWatchdog`, WFP helpers).
- Older Python gate/policy code and PowerShell launcher scripts.
- Documentation that still describes the Python gate as the current runtime.
- Machine-specific `private/` files, runtime state, logs, reports, and Python bytecode.

This mismatch is a release-blocking packaging defect. Do not run the old Python launcher as proof of the native architecture, and do not assume every included executable corresponds to the included C++ source.

## Review-host test result

Command: `python -m pytest -q`

Result: **28 passed, 1 skipped** (3.60 seconds).

The skipped test is guarded by `os.name == "nt"` and therefore did not exercise the watchdog on this non-Windows review host. The test result does not validate WFP, process containment, UAC, FlClash integration, or Windows replacement.

## Historical evidence found in the archive

- `reports/native-wfp-regression.log` records 17 named isolated WFP checks passing for Claude and 17 for Kiro. This is historical evidence only; it was not rerun in this review.
- `reports/migration/latest.json` records `CUTOVER_FAILED`, step `VERIFY_LISTENER_OWNER`, because port 17892 was not owned by the FlClash controller process. It says rollback was `RESTORED`.
- The archive includes `AISLiteNative.next.exe` and `AISLiteWatchdog.exe`, and an acceptance script intended to stage the candidate, sample memory, run isolated WFP tests, suspend the manager, check watchdog recovery, and restore the prior executable on failure.
- No `native-acceptance.log` showing PASS, final installed executable hash, or successful replacement record was found.

## Security handling

Excluded from the review export and must remain untracked:
- `private/config.json`
- `private/*manifest*.txt`
- `private/flclash-listener-preview.yaml`
- `runtime/`
- `logs/`
- machine-specific migration and diagnostic output
- `.exe`, `.pyc`, and generated binaries

The private configuration and manifests are machine-specific. Do not copy them to GitHub, even though the target repository is private.

## Required target-host actions

1. Confirm the previous Administrator PowerShell acceptance window did not remain pending. The conversation record ends before the Enter action and before any acceptance result.
2. Inspect the current running version and confirm both persistent WFP emergency locks before changing anything.
3. Run native acceptance from elevated PowerShell only after saving work and closing Claude/Kiro.
4. Require all of the following before accepting the candidate:
   - Candidate and watchdog executable hashes recorded.
   - Both WFP locks independently verified.
   - Both clients launch and function through the approved FlClash path.
   - 17 isolated WFP regression checks pass.
   - Whole-manager suspension is recovered by the independent watchdog.
   - Both clients and their process groups are terminated only after WFP locks are confirmed.
   - Combined sampled working set remains strictly below 20,000,000 bytes.
   - Final report says PASS and rollback is not invoked.
5. If any check fails, retain the prior executable and verify both WFP locks. Never remove prior-version or rollback material on a failed/ambiguous run.

## Current verdict

**NOT READY FOR VERSION REPLACEMENT.** The supplied archive does not prove that native acceptance ran to completion. Local unit/static tests pass, but Windows-only and live network safety properties remain unverified.
