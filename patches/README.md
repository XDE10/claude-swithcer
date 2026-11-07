# Native hardening patch

The branch `native-hardening-2026-11-07` contains `native-hardening-2026-11-07.patch.gz`, a gzip-compressed unified patch against the sanitized source archive supplied for the 2026-11-07 review.

The patch updates the native watchdog failover deadline and lock-before-kill ordering, moves the manager into ACTIVE before the first WFP unlock, hardens the acceptance script to stage and roll back both native binaries, adds a staged native build script, adds task verification, adds source-contract tests, and updates release/DNS/legacy documentation.

The full sanitized source package is delivered separately in this conversation as `AI_Switcher_Lite_native_hardened_2026-11-07.zip`. It excludes private configuration, manifests, logs, runtime state, reports, and prebuilt executables.

This repository branch is a patch/review handoff, not yet a complete mirror of every source file from the local project. The full source package is the baseline to apply the patch against. Do not interpret the patch branch as a production release.
