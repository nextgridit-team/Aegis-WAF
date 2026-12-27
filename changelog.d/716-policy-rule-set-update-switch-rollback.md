---
category: Added
title: Show when a policy uses an older rule set and offer a one-step switch with rollback
---
- **Older rule set notice.** Policy reads, the Policies page and MCP `list_policies`/`get_policy` now report `rule_set_update` when a policy references an older bundled OWASP CRS set than the one in this build, naming both versions and whether the newer set contains security fixes. Curated sets on an older source show that they need an upstream review first.
- **Preview, switch and return.** `GET /api/policies/{id}/rule-set-update` previews the incompatible exclusions and the effect on recorded traffic of the applications using the policy (newly blocked, newly allowed, unknown coverage and what records cannot show). `POST /api/policies/{id}/rule-set/switch` switches to the bundled set in one step, keeping sensitivity, limits, modes and fitting exclusions; `POST /api/policies/{id}/rule-set/rollback` returns to the previous set and settings. Both require the normal policy permissions and MCP simulation receipt, and both audit the change (`policy.rule_set_switched`, `policy.rule_set_rolled_back`).
- **Upgrade note.** Existing policies are never switched automatically; the notice appears until a person or authorized agent asks for the switch.
