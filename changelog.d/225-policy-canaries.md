---
category: Added
title: Policy edits can be canaried before they govern responses
---

- **The canary lifecycle.** `POST /api/policies/{id}/canary` stores a policy edit as the pending next revision with an observe window (15 minutes by default, at most 24 hours) instead of applying it: the active spec is untouched, so no response changes during the window. The gateway evaluates the pending revision's managed-signature decision on the same requests and records where it differs from the active one as `would_change` samples — the directional split (would block more / would allow more) and the matched rule IDs, never request bodies, capped at 200 stored samples per canary.
- **Promotion is explicit and audited** (`policy.canary_promoted`), or automatic at window end when submitted with `auto_promote` (`policy.canary_auto_promoted`); an early automatic promotion is refused. `GET /api/policies/{id}/canary` returns the grouped state; `cancel` drops the edit as a recorded dead end. Snapshot-cache format 8 carries open canaries (deception settings and application field declarations carry 6 and 7 on main).
- **Boundary.** The shadow compares the managed-signature decision (scoped exclusions, thresholds, waivers); flood, bot and network decisions are single-evaluated because they consume shared state. Each canaried request runs at most one additional bounded managed inspection on the buffered prefix, and degrades to no sample when inspection slots are busy. The automatic rollback trigger on baseline-route error rates is stage 2 (#356).
