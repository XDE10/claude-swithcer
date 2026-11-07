# Native hardening patch

The branch `native-hardening-2026-11-07` contains `native-hardening-2026-11-07.patch.gz`, a gzip-compressed unified patch against the **original 2026-11-07 uploaded project archive** (`AI_Switcher_Lite_FlClashOnly(1).zip`). It is not a patch against the sanitized handoff ZIP.

The patch updates native watchdog failover timing and lock-before-kill ordering, transitions the manager to ACTIVE before the first WFP unlock, hardens acceptance to stage and roll back both native binaries, adds a staged build script, task verification, source-contract tests, and DNS/release documentation.

The separately delivered `AI_Switcher_Lite_native_hardened_2026-11-07.zip` already contains those source changes and additionally quarantines the old PowerShell/Python launcher path. **Use that ZIP as the ready-to-review source package; do not apply this patch to it again.**

This repository branch is a patch/review handoff, not yet a complete mirror of every source file from the local project. It is not a production release approval.
