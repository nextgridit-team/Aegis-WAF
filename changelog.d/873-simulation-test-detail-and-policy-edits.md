---
category: Added
title: Simulation tests name themselves, suggest the narrowest exception, and policy edits cover modes and limits
---

- **A failed or blocked test explains itself.** Simulation test payloads accept an optional `name` (up to 128 bytes) echoed in each `test_results` entry, each entry returns its `expected` value next to `outcome`, and every blocking explanation fills in the deciding policy, the matched rule id with its own matched request field, and a top-level matched field — including temporary blocks, rate limits and frequency-driven bot blocks that carried none before.
- **The narrowest scoped exception is returned ready to use.** A block decided by managed signatures carries `suggested_exception` with `rule_ids`, `path_prefix` and `parameters` in the exact scoped-exclusion input shape, built from the matched detection rules and matched argument names (never values), for a described request, a failed simulation test or a recorded blocked log row whose stored managed result ran in block mode; non-managed blocks and observe-mode matches carry none.
- **Policy edits cover the common protection settings.** `POST /api/policies/{id}/edits` and MCP `edit_policy` add `set_enforcement_mode` (policy and managed-signature modes together, the one-step Observe to Block change), `set_signature_mode`, `set_paranoia_level`, `set_body_limit` with its action, `set_flood_limits` and `set_detection_pack`, all through the existing save path so validation, simulation receipts, tighten-only rules and audit are unchanged.
- **Documentation and skill.** The management contract, the agent-access guide and the bundled agent skill describe the new edit kinds, result fields and suggestion shape.
