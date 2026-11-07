# Native Lite — 2026-11-07 review and patch record

## User's requirements preserved
- Native C++ session manager; no resident Python or PowerShell.
- Keep Claude and Kiro installed and protected by their existing WFP rules.
- Keep FlClash as the sole proxy path.
- Keep all generated logs/reports/backups under the project root.
- Strict combined Lite working-set target: less than 20,000,000 bytes.
- Do not replace the installed version until Windows acceptance passes and rollback is proven.

## Source-level defects fixed in this patch
- Watchdog used a 90-second stale-heartbeat timeout for every non-ACTIVE phase, including CLOSING. A manager suspended during cleanup could therefore leave a 90-second failover window. It now uses 8 seconds outside STARTUP.
- Manager switched the watchdog to ACTIVE only after both WFP scopes had been unlocked. It now switches to ACTIVE before the first unlock, covering partial-unlock failure/hang.
- Watchdog previously terminated the manager early in non-ACTIVE recovery before applying both locks. It now applies both WFP locks first, then terminates the manager so its job objects close and kill protected clients.
- Acceptance script now logs old/candidate manager and watchdog SHA-256 values; requires both Kiro's GUI window and local gateway listener; and evaluates the greater of sampled combined working set and the manager/watchdog lifetime high-water sum.

## Tests run on review host
`python -m pytest -q`: **38 passed, 1 skipped**. The skipped test requires Windows and does not validate WFP or native process control on this host.

Additional platform-independent contract tests assert the failover ordering and acceptance gates. They do not replace Windows integration testing.

## Not completed
- No native Windows rebuild was possible in this review environment. A guarded source-apply script was added; it verifies the native task entry points, backs up changed files under `backups/`, quarantines obsolete active-path launchers, and explicitly does not replace EXEs or modify WFP.
- No real Windows DNS Client / DNS delegation capture was run.
- No whole-manager suspension test against the actual installed WFP helpers was run.
- No candidate replacement was performed.
- No post-reboot or rollback rehearsal was completed.

## Critical DNS note
The archived WFP regression only tests app-scoped filters. It does not test the Windows DNS Client service, which can perform DNS on behalf of applications. Therefore the 17 WFP checks cannot be used to claim DNS leak prevention. The target Windows host must test FlClash TUN `strict-route`, DNS hijack coverage, and actual outbound DNS packets with FlClash stopped, paused, and in DIRECT mode.

## Secret rotation
The supplied archive included `private/config.json` with a controller secret. It was excluded from GitHub. Rotate the FlClash controller secret on the local machine and regenerate the private config before any further use.
