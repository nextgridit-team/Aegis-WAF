---
category: Security
title: The AI provider dial guard judges NAT64-wrapped endpoints by the address they embed
---
- **NAT64 forms are no longer a way around the refusal.** An AI provider endpoint that resolves to a NAT64-wrapped address (the well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48` prefixes) is now judged by the IPv4 destination embedded in it, using the same unwrapping the upstream probe and the forwarding guard already share. A metadata endpoint or any other refused destination wrapped in NAT64 form is rejected before the connection opens; non-canonical wrapped forms, whose embedded reading cannot be trusted, are rejected too.
- **Evidence.** A new Go test pins both directions: wrapped forms of the metadata endpoint, of the `100.100.100.200` literal and a non-canonical `/48` form are refused, while NAT64 forms of public and private endpoints stay dialable. The test fails on the previous revision.
- **Upgrade note.** None. Deployments that reached an AI provider through a NAT64 translating gateway lose nothing: the embedded destinations they use stay allowed.