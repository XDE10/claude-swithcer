# Local binary prerequisites

The native runtime requires the existing, user-specific WFP helper executables `wfp_guard.exe` and `KiroWfp.exe` in this directory. They are intentionally not distributed or committed because the supplied copies came from the user's current installation and their provenance/source build is not reproducible from this package. Preserve the known-good local copies and verify their SHA-256 against the locally pinned values in `native/guard.hpp` before acceptance.

`windows/Build-Native.ps1` builds the manager, watchdog, and WFP probe into staged outputs. It does not build or replace these two existing WFP helpers.
