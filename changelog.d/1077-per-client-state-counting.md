---
category: Security
title: The remaining per-client state counts IPv6 clients per their /64 prefix
---
- **Per-client counting completed.** The accept-time per-address connection cap, the per-client open WebSocket socket cap, the tarpit per-client concurrency cap, the sticky divert window and the field-learning distinct-client count now also count an IPv6 client per its /64 prefix, completing the sweep begun in #1010. IPv4 clients, and IPv4 addresses written in IPv6 form, keep being counted per address. The connection cap's trusted-proxy exemption keeps matching operator-configured CIDRs on the exact address, and access logs, address lists, country lookups, the crawler verifier cache, temporary blocks and the divert signal keep the exact address.
- **Upgrade note.** Visitors sharing one IPv6 /64, such as a household, now also share these per-client budgets with each other: connections per address, WebSocket sockets per client, tarpit concurrency and the divert window.
