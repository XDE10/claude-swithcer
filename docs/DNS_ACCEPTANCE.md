# Windows DNS delegation acceptance — mandatory before release

The archived 17-case WFP probe exercises application-scoped filters. It does **not** prove that Windows DNS Client service traffic cannot leave through a physical interface on behalf of Claude or Kiro.

Do not edit the user's FlClash configuration automatically. First preserve a backup and inspect the active TUN settings. The previous review observed UDP/53 DNS hijack but did not establish that `strict-route` was enabled.

## Required evidence on the target Windows host

1. Record active FlClash mode, TUN enabled state, `strict-route`, DNS mode, DNS hijack entries, and active interface routes.
2. Start a packet capture that records interface identity, IPv4/IPv6, UDP/TCP, and destination port. Capture both physical and TUN interfaces.
3. Trigger fresh, uncached DNS lookups through Windows DNS Client while Claude and Kiro are protected.
4. Repeat with FlClash paused, stopped, and switched to DIRECT. Expected behavior is fail-closed: protected apps must not receive usable DNS resolution via an unapproved physical-interface path.
5. Inspect TCP/UDP port 53 and any configured DoT/DoH endpoints. Do not treat a successful `Resolve-DnsName` call alone as proof of safe routing.
6. Preserve the packet capture, FlClash configuration snapshot (with secrets redacted), route table, and exact test timestamps under the project `reports/` directory.

## Pass criteria

- DNS queries from the protected session are either handled by the approved FlClash/TUN path or fail closed.
- No protected-session DNS request is observed leaving a physical interface directly to an unapproved resolver.
- IPv4 and IPv6 are both covered.
- FlClash pause/stop/DIRECT transitions do not create a temporary direct-DNS window.

Until this evidence exists, release status remains **DNS NOT VERIFIED**. App-scoped WFP probe results must not be used to claim DNS delegation is blocked.
