---
category: Security
title: The egress dial guards judge every wrapped address spelling by the address it embeds
---
- **Wrapped spellings are judged by their embedded destination.** The AI provider dial guard, the upstream probe and the forwarding guard now share one unwrap for every IPv6 spelling that embeds an IPv4 destination: the NAT64 ranges covered before, plus 6to4, Teredo and IPv4-compatible spellings. A wrapped form of a destination any of the guards refuses is rejected before the connection opens on all three dial paths, and wrapped forms of legitimate public and private endpoints stay dialable. Forwarding refusals of wrapped destinations are audited under a `wrapped_` class prefix instead of the NAT64-specific one.
- **Evidence.** New Go tests beside the existing wrapped-form tests in all three guard test files pin both directions — wrapped refused destinations rejected, wrapped forms of legitimate endpoints and the IPv6 loopback kept dialable — and fail on the previous revision.
- **Upgrade note.** None. Deployments that reach upstreams or AI providers through wrapped spellings of legitimate addresses keep working.
