# Native release checklist

## P0 — before replacement
- [ ] Rebuild `AISLiteNative.next.exe` and `AISLiteWatchdog.exe` from the reviewed source and record compiler/toolchain plus SHA-256.
- [ ] Confirm the scheduled tasks launch `Lite-Hidden-TaskHost.vbs` and that the VBS launches the native executable directly (no resident PowerShell/Python).
- [ ] Verify both persistent WFP emergency locks before testing.
- [ ] Run 17 WFP regression probes for Claude and Kiro using the installed helper binaries.
- [ ] Suspend the entire manager while ACTIVE; prove both WFP locks are restored within 8 seconds and before the protected process jobs terminate.
- [ ] Repeat suspension while CLOSING and during partial unlock.
- [ ] Test Windows DNS Client delegation with packet capture; test FlClash TUN `strict-route`, DNS hijack, stop/pause/DIRECT transitions.
- [ ] Test external IPv6, UDP, TCP DNS, and DoH bypass.
- [ ] Verify simultaneous Claude and Kiro windows plus Kiro gateway readiness.
- [ ] Record sampled combined working set and manager/watchdog lifetime high-water sum; require both below 20,000,000 bytes.
- [ ] Record old/new manager and watchdog hashes, perform rollback rehearsal, then decide whether to replace.

## P1 — reliability
- [ ] 30 startup/shutdown cycles, 5 reboots, and an 8-hour concurrent-session soak.
- [ ] Test PID reuse, duplicate launch requests, stale/corrupt IPC, FlClash restart, controller outage, node switch, and helper timeout.
- [ ] Verify all reports, logs, runtime state, and backups stay under the project root.

## P2 — packaging
- [ ] Move legacy Python/PowerShell resident prototype out of the active runtime path or clearly quarantine it.
- [ ] Add a reproducible build script and source-to-binary manifest.
- [ ] Keep `private/`, `runtime/`, `logs/`, `reports/`, and all compiled executables out of source control.
