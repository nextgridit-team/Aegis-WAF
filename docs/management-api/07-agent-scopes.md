## Agent scopes and the portable skill

Agent scopes: `read` (always included), `evidence`, `draft`, `propose`, `enforce`, `configuration`, `certificates`, `agent_admin`.
Broad management uses `list_management_operations`, `get_management_contract` (one `operation` pattern per entry), `management_read` with `{method:"GET",path,input?}` for GET reads only, and `management_operation` with `{method,path,input,simulation_id?}` for changes (it still accepts GET for existing clients).
`management_read` refuses every other method and carries the MCP read-only hint for every key; operations that contact an external service (the CA directory lookup) are excluded from `management_read` and stay on `management_operation`.
Both tools enforce the same per-route scopes, application boundaries and audits.
The list tools return summaries by default: `list_policies` rows carry counts instead of rule snapshots and `get_policy` reads one complete policy by id; `{"detail":"full"}` returns the complete list.
A key holding only `propose` (plus implicit read) can stage a simulated change for a person to approve through the console with `propose_change`, read its own proposals with `list_proposals`, and cannot apply changes; see [agent proposals](../agent-access.md#human-approval-for-agent-changes).
Account/session/bootstrap operations and new MCP-key creation are hard-denied regardless of scopes.
Scope visibility does not make every listed operation executable: `list_management_operations` returns `restriction_index` (each restriction tag mapped to zero-based positions in `operations`), `restriction_help` (what each tag means) and `boundary` (the key's applications, `tighten_only` flag and caps).
The restriction tags cover application scope (`workspace_only`, `application_path`, `application_target`, `application_payload`, `application_query_filter`, `application_filtered`), `simulation_receipt`, tighten-only limits (`tighten_only_refused`, `tighten_only_ownership`, `tighten_only_non_loosening`, `tighten_only_applications`, `tighten_only_bounded`, `tighten_only_caps`) and `management_read_excluded`.
Discovery never checks whether a resource id exists, so it does not disclose out-of-scope resources.
A key with `application_scope` discovers applications, policies and rules with `list_applications`, `list_policies` and `list_rules`; the management collections `GET /api/sites`, `GET /api/policies` and `GET /api/rules` remain workspace-only.
`get_policy`, policy saves and named edits require every assigned application inside `application_scope`, so a policy shared beyond the scope is refused (though `list_policies` may show it when one assignment is in scope), and a `tighten_only` key cannot remove an assigned application.
For per-application evidence, single-application keys may omit `site_id` on `list_access_logs` and the API contract tools and `get_dashboard` and `list_evidence` fill it automatically; multi-application keys must pass an in-scope `site_id` and `get_dashboard` and `list_evidence` refuse them; `get_posture`, `get_request_details` and `explain_request` check their application against the scope.
Existing-key revocation requires `agent_admin`.
Configuration changes can affect routing/trust/protection boundaries.

`GET /agent-access/skill` downloads the authenticated `aegis-waf.zip` portable skill bundle (binary ZIP, not JSON).
MCP `get_agent_skill` returns the `SKILL.md` start text by default and one named reference (`references/permissions.md` or `references/playbooks.md`) when given its `file` argument, as structured documentation separate from general management operations; `{"include_license":true}` adds the LICENSE text.
Import behavior depends on the agent client.
