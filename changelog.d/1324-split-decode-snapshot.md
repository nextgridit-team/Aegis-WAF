---
category: Changed
title: Snapshot cache decoding is split into named steps
---
- **Snapshot cache decoding is split into named steps.** The sealed snapshot restore path now runs one named step per section (identity keys, temporary blocks, emergency rules, field declarations, contracts, enforcement, rate state, signature sets, certificates, applications, policies, bindings, rule set watches, canaries, geolocation and local location) instead of one long function. Behavior, refusal messages and the cache format are unchanged.
