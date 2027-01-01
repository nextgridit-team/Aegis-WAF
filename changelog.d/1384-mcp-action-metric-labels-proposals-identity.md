---
category: Fixed
title: MCP action metric names the proposal and identity tools instead of unknown
---
- **Proposal and identity tool calls keep their own metric label.** `aegis_mcp_actions_total` now counts `propose_change`, `list_proposals` and `get_agent_identity` under their own `tool` label instead of folding them into `unknown`. The regression test now walks every tool the agent server registers, including those added outside the convenience-tool list, and requires its bounded metric label to equal its name; a name that is not registered still counts as `unknown`.