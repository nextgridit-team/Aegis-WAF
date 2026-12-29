---
category: Security
title: IPv6 clients are counted per their /64 prefix
---
- **Per-client counting.** A client on IPv6 is now counted per its /64 prefix everywhere Aegis keeps per-client state: the request-rate budgets and their per-endpoint overrides, the bot challenge and request-frequency state, the connection caps (at accept time and per site), the WebSocket socket cap, the inspection body-wait quota, the client-risk records, the shared-backend work identity, the tarpit and sticky-divert windows, and the field-learning distinct-client count. IPv4 clients, and IPv4 addresses written in IPv6 form, keep being counted per address. Access logs, address lists, country lookups and client-risk records keep the exact address, and the charge order from #1009 is unchanged.
- **Sign-in throttles.** The dashboard and application sign-in attempt limits also count an IPv6 peer per its /64; the per-username limits are unchanged.
- **Upgrade note.** Visitors sharing one IPv6 /64, such as a household, now also share these per-client budgets with each other. A block scoped to a whole /64 affects the same neighbours; temporary blocks keep the exact CIDR their operator chose.
