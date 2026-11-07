# Developer ↔ Independent Reviewer passes

1. **Review A (architecture):** Retained original WFP scoped firewall binaries and removed bundled Mihomo. Identified the requirement for a loopback-only gate rather than direct FlClash access. Implemented a new per-session Python gate.
2. **Review B (fail-open cases):** Found permissive `allow-lan` value type, missing group membership, and indirect `DIRECT` proxy types. Fixed controller validation and added negative tests.
3. **Review C (Windows process identity):** Found `py.exe` PID != actual Python listener PID. Launcher now resolves Python 3.11 interpreter directly and checks TCP OwningProcess against readiness PID.
4. **Review D (legacy collision):** Old SYSTEM tasks share the same WFP provider IDs. WFP mutations now refuse to run if old tasks remain enabled. Automated in-place upgrade is blocked until native audit.
5. **Review E (faults):** Added 1000 malformed config cases, 1000 freshness checks, and 1000 local TCP denied-connection attempts; corrected test assumptions for TCP RST vs orderly EOF.
6. **Review F (status):** Existing WFP helpers emit filter *counts* only, not complete semantic proof. Current build is labeled `NOT APPROVED FOR PRODUCTION` and cannot be used to justify deleting prior install.

Outstanding: Windows native WFP / UAC / process tree / simultaneous-session tests. Stronger approach would use a genuinely per-session kernel policy or trusted on-demand SYSTEM broker that relocks on crash, neither of which is implemented here.
