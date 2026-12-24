---
category: Added
title: MCP contract documents the policy write/rollback payloads and every catalog route
---

- `get_management_contract` accepts an optional `operation` pattern (for example `POST /api/policies/{id}/rollback`) and returns only that operation's documentation and required scope instead of the whole contract.
- The contract documents the policy create/replace, history, rollback and delete payloads from the handlers: the `policyInput` wrapper (`spec`, `applications`, `revision`, `refresh_rules`, `refresh_rule_ids`), revision and 404/409 semantics, the `{revision,target_revision}` rollback body and `{"rolled_back":true}` response.
- The contract ends with a complete MCP operation index (all 124 catalog routes with their required key scopes). Tests enforce that every catalog route stays documented and that index scopes match the live scope function.
