---
adwardo: minor
---

Docker now ships first-run defaults in `/etc/adwardo/defaults.yaml`. Remove `--container` from custom startup commands. Existing volumes keep their settings. Native and Docker installations accept the same IPv4 and IPv6 listener addresses. Check network access before starting an imported configuration. Without client rules, any reachable client can query DNS. Wildcard listeners can now forward to remote resolvers on the same port while still rejecting direct self-loops.
