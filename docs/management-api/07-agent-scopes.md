## Agent scopes and the portable skill

Agent scopes: `read` (always included), `evidence`, `draft`, `propose`, `enforce`, `configuration`, `certificates`, `agent_admin`.
Broad management uses `list_management_operations`, `get_management_contract` (one `operation` pattern per entry), `management_read` with `{method:"GET",path,input?}` for GET reads only, and `management_operation` with `{method,path,input,simulation_id?}` for changes (it still accepts GET for existing clients).
`management_read` refuses every other method and carries the MCP read-only hint for every key; operations that contact an external service (the CA directory lookup) are excluded from `management_read` and stay on `management_operation`.
Both tools enforce the same per-route scopes, application boundaries and audits.
The list tools return summaries by default: `list_policies` rows carry counts instead of rule snapshots and `get_policy` reads one complete policy by id; `{"detail":"full"}` returns the complete list.
A key holding only `propose` (plus implicit read) can stage a simulated change for a person to approve through the console with `propose_change`, read its own proposals with `list_proposals`, and cannot apply changes; see [agent proposals](../agent-access.md#human-approval-for-agent-changes).
Account/session/bootstrap operations and new MCP-key creation are hard-denied regardless of scopes.
Existing-key revocation requires `agent_admin`.
Configuration changes can affect routing/trust/protection boundaries.

`GET /agent-access/skill` downloads the authenticated `aegis-waf.zip` portable skill bundle (binary ZIP, not JSON).
MCP `get_agent_skill` returns the `SKILL.md` start text by default and one named reference (`references/permissions.md` or `references/playbooks.md`) when given its `file` argument, as structured documentation separate from general management operations; `{"include_license":true}` adds the LICENSE text.
Import behavior depends on the agent client.
