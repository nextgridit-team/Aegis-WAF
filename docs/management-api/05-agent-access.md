## Agent access and keys

- `GET/PUT /agent-access`: `{enabled:false|true}`.
  `GET /agent-keys` returns metadata only.
  `POST /agent-keys`: `{name,scopes:["read"],allowed_addresses:{object_ids:[],group_ids:[]},expires_in_days:90}` returns 201 with a one-time `api_key`.
  `DELETE /agent-keys/{id}` revokes.
  Creation requires nonempty valid source selection.
  Dashboard APIs require administrator session and CSRF.
- `/mcp` on management uses separate bearer authentication, source checks and tool permissions, not dashboard sessions.
  Management routes are split into `management_read` (GET only, refusing every other method and marked read-only for every key) and `management_operation` (changes; GET remains accepted for existing clients), sharing the same catalog, scopes, application boundaries and audit.
  The `get_agent_identity` tool returns the calling key's own `{id, name, actor, scopes, boundary}` metadata (no admin scope required) so its `actor` string can filter `GET /api/audit`.
  See [transport, tools and limits](../agent-access.md).
- Change proposals (administrator session, CSRF required): `GET /agent-proposals` returns at most the newest 200 proposals (open proposals first, then newest), filtered to the caller's application scope, each with `can_approve` and `can_reject`; `GET /agent-proposals/{id}` adds the exact `method`, `path`, `input` and stored `diff`; `POST /agent-proposals/{id}/reject` closes an open proposal without applying it; `POST /agent-proposals/{id}/approve` simulates the stored operation again against the present configuration.
  When the new simulation result or configuration version differs, approval returns 200 with `applied:false`, `outcome:"simulation_changed"`, the new and previous simulation and a `confirmation_fingerprint`; repeat the request with `{confirmed_fingerprint}` to apply.
  Approval applies as the approving administrator in one transaction with the decision, configuration version bump and audit rows, so the caller's role and application scope must allow the proposed operation itself.
  A proposal is created by the MCP `propose_change` tool (scope `propose`) with `{method,path,input,reason,expires_in_minutes?,lookback_minutes?,max_events?,test_payloads?}`; max 10 open proposals per key, expiry 5–10080 minutes (default 1440), reason up to 1000 runes.
  Credential-bearing operations and the API contract import cannot be proposed.
