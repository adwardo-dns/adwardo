---
adwardo: patch
---

Rename the workspace libraries from `rustfilter` and `rustdns` to `adwardo-filter` and `adwardo-dns`. Library users should update their Cargo dependencies, local paths and Rust imports (`adwardo_filter` and `adwardo_dns`). The `adwardo` command and configuration stay the same.
