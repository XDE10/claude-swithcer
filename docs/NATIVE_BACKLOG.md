# Native candidate — prioritized backlog

## P0 — before any replacement

- [ ] Reconcile archive generation: native C++ runtime, legacy Python files, launchers, documentation, and binaries must not be mixed ambiguously.
- [ ] Rebuild `AISLiteNative.exe` and `AISLiteWatchdog.exe` from exact checked-in source on the target Windows toolchain; record compiler/version/flags and SHA-256.
- [ ] Run elevated native acceptance and retain an immutable report.
- [ ] Verify lock-before-kill ordering for manager hang, crash, watchdog helper timeout, and UAC/elevation denial.
- [ ] Validate FlClash listener PID ownership, approved egress, and failure transitions.
- [ ] Validate process-scoped WFP rules against real client binaries and descendants, including IPv6 and DNS paths.
- [ ] Prove simultaneous Claude + Kiro working set is below 20,000,000 bytes.
- [ ] Perform rollback rehearsal and record prior/candidate hashes.

## P1 — reliability

- [ ] 30+ startup/shutdown cycles and 5+ reboots.
- [ ] 8-hour concurrent-session soak test.
- [ ] Test stale/corrupt request state, duplicate launch requests, and PID reuse.
- [ ] Test watchdog helper hangs and partial WFP-lock failures.
- [ ] Test FlClash restart, controller outage, node switch, and DIRECT route transition.

## P2 — packaging

- [ ] Separate native release package from archived Python prototype.
- [ ] Generate a source-to-binary build manifest.
- [ ] Ensure `private/`, `runtime/`, `logs/`, `reports/`, bytecode, and machine-specific manifests are excluded by default.
- [ ] Add a clean-machine setup and uninstall/rollback guide.
