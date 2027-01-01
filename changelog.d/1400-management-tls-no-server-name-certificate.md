---
category: Fixed
title: Management TLS keeps the management certificate on connections without a server name
---
- **A management TLS connection without a server name no longer receives a newer site certificate.** With `MANAGEMENT_TLS=true`, an IP-address visit now selects a stored certificate covering the listener's local address or a loopback name, the same way `auto` mode selects, instead of the stored certificate with the latest expiry. Management access over an address stays verified after a longer-lived site certificate becomes active.
