---
category: Fixed
title: Rules page and agents report when an assigned policy replaces a standalone rule
---
- **Rules page.** The list, the details and the confirmation before activation say when a rule is not in use because its application uses a policy, name that policy, and say what to do: add the rule to the policy. The notice after activation says the same. No rule or policy behaves differently.
- **Agents.** `GET /api/rules`, MCP `list_rules` and `POST /api/rules/{id}/activate` report `effective`, `effective_scope`, `effective_source`, `effective_reason` and `effective_policies`.
