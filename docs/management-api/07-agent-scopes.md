## Agent scopes and the portable skill

Agent scopes: `read` (always included), `evidence`, `draft`, `enforce`, `configuration`, `certificates`, `agent_admin`. Broad management uses `list_management_operations`, `get_management_contract` and `management_operation` with `{method,path,input,simulation_id?}`. Account/session/bootstrap operations and new MCP-key creation are hard-denied regardless of scopes. Existing-key revocation requires `agent_admin`. Configuration changes can affect routing/trust/protection boundaries.

`GET /agent-access/skill` downloads the authenticated `aegis-waf.zip` portable skill bundle (binary ZIP, not JSON). MCP `get_agent_skill` returns the same files as structured documentation, separately from general management operations. Import behavior depends on the agent client.
