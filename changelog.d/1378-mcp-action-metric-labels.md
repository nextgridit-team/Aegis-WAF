---
category: Fixed
title: MCP action metric names five convenience tools instead of unknown
---
- **Convenience tool calls keep their own metric label.** `aegis_mcp_actions_total` now counts `check_protection`, `explain_request`, `get_api_contract_inventory`, `get_api_contract_violations` and `list_undeclared_endpoints` under their own `tool` label instead of folding them into `unknown`. A regression test walks every tool `agentTools()` registers and requires its bounded metric label to equal its name.
