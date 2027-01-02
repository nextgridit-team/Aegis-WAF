## Declarative rules and traffic capture

Rule writes accept a `RuleSpec`: `schema_version:1`, `name` (1–120 bytes), `scope:{site_id,path_prefix?}`, `all` with 1–12 conditions (`field`, optional `key`, `op`, `value`), `action` (`observe` or `block`; policy-group rules may also use `divert`, `tarpit` or `decoy` when the policy enables deception actions), `ttl_seconds` (60–86400) and optional `evidence_ids` (at most 20).
See the [rule format and limits](../rules.md#version-1-format).
New and edited rules are disabled drafts; activation applies protection for a bounded lifetime.
While a rule is attached to an active or permanent emergency entry another actor created, a tighten-only key may not change its stored specification: the edit, rollback, inline `rule_updates` change in a policy save and an activation that would change the stored specification answer 403 with code `tighten_only_refused` (see 26-emergency-rules.md); an activation that repeats the stored specification stays allowed.
A tighten-only key may only strengthen a rule's action on every rule operation: activation, edit and rollback answer 403 with code `tighten_only_refused` when the new action is weaker (observe may not replace another action, and block may not be replaced by a different action), while changes between the deception actions and strengthenings stay allowed.
MCP protection changes also require the simulation gate (09-mcp-simulation-gate.md).

- `POST /api/rules`: validate and save a new `RuleSpec` as a disabled draft; returns `{id}`.
- `PUT /api/rules/{id}`: replace a rule with a complete `RuleSpec`; saves it as a disabled draft, clears the expiry and increments the revision; returns `{id}`.
- `POST /api/rules/{id}/activate`: `{action, ttl_seconds}` where action is `observe` or `block` and TTL is 60–86400 seconds.
  Returns `{activated:true, action, in_effect, policy_bound, effective_source}`; when the application has an assigned policy, `effective_source` is `assigned_policy`, `in_effect` is false and a `message` explains that the policy replaces standalone activation.
- `POST /api/rules/{id}/disable`: `{}`; disables the rule while preserving history and returns `{disabled:true}`.
- `POST /api/rules/{id}/rollback`: `{}`; restores the immediately preceding saved state and its original expiry, returns `{rolled_back:true}`, and returns 409 when no previous revision exists.
- Rule deletion and the version 1 JSON schema route take no request body and are allowlisted as no-body operations in the operation index.
- `GET /api/traffic-settings`: rows of `{site_id, settings}` for every application with saved sampling settings.
- `PUT /api/traffic-settings/{id}`: complete replacement sampling configuration for one application: `enabled`, `capture_path`, `query_keys`, `header_keys`, `json_body_keys`, `sample_every` (1–10000), `max_per_minute` (1–600), `retention_hours` (1–168), `security_events_disabled`, `security_samples` and optional `redact_patterns` (at most 8 patterns of 1–256 bytes, each a valid regular expression).
  Allowlists must be arrays of at most four keys each; use `[]` for none.
  Returns the saved settings; unknown applications return 404.
- `GET /api/traffic-events?site_id=1`: latest 100 unexpired captured evidence events, optionally scoped to one site (`site_id` must be a positive integer); returns `{id, at, site_id, expires_at, data}` rows.
- `POST /api/rules/replay`: `{rule: RuleSpec, event_ids: ["..."]}` with 1–200 event IDs (each 1–128 bytes).
  Rejects missing, expired or foreign-site event IDs rather than omitting them.
  Returns `{counts:{matched,not_matched,unknown}, results:[{event_id,result}], live_requests_sent:0}`.
