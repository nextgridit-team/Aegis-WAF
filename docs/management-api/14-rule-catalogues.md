## Workspace rule catalogues

`POST /api/rule-feeds` accepts `name`, `url` and optional `site_id`.
Omit `site_id` or use `0` for a version 3, 4 or 5 packaged workspace release (legacy version 2 manifests remain supported); positive IDs retain version 1 application imports.
`GET /api/rule-feeds` lists sources with sync state, `candidates`, `pending`, and each source's stored `rule_count` against the enforced `rule_limit`; it also reports `catalogue_published_at` (when the current catalogue rows were published, including the bundled image seed) and `catalogue_revision`, while `last_success` stays the last completed network sync and is null for a bundled catalogue that has never synced.
`notice` carries a calm sentence when an official source serves this development build's own unsigned rule release ("the rules in this build are newer than the last signed release"); `error` stays empty, `last_success` stays unchanged and nothing is installed.
`GET /api/rule-catalog` lists available shared rules with stable `id`, `feed_id`, `entry_id`, `revision`, `digest`, `spec`, `metadata`, `pack`, `cves`, `technology`, `technology_scoped`, `updated_at`, `feed_name`, `official`, `retired`, `replaced_by` and `recommended`.
`retired` is true for a rule superseded by `replaced_by` (its successor's stable entry ID); a retired rule remains available while the archive retains it.
`recommended` marks the official feed's curated default selection; a legacy release without a selection marks every active official rule recommended.
Optional `cve`, `technology`, `pack` and `updated_since` (RFC3339) filters reduce the read; `summary=true` omits `spec` and `metadata` and returns `id`, `feed_id`, `entry_id`, `name`, `revision`, `digest`, `pack`, `cves`, `technology`, `technology_scoped`, `feed_name`, `official`, `available`, `updated_at`, `retired`, `replaced_by` and `recommended`; `limit` (1–200) and `offset` bound pages.
Unknown or malformed filters return 400, and the unfiltered default keeps the complete list.
Use these IDs in policy group `rule_ids`, alongside native rule IDs.
`GET /api/rule-feeds/{id}/items` includes full metadata, availability, `retired`, `replaced_by`, and pinned-policy/update status.
A schema-5 descriptor carries `selection.recommended` (1–100 active rule IDs) and `selection.rationale`; schema-2 rule files carry `deprecated_by` and `supersedes`.
Existing sync/delete endpoints support both scopes; `/import` accepts legacy application sources only.
A successful sync reports `rules_added` and `rules_updated` catalogue rule ids alongside `synced`, `policies_updated` and `rules_deselected`, and records `feed.rule_added` / `feed.rule_updated` audit entries for the change feed.
A sync that finds only this build's own unsigned official release reports `synced: true` with the calm `notice` and installs nothing.
A sync that would grow a source past `RULE_FEED_SOURCE_LIMIT` or the workspace past `COMMUNITY_RULE_BUDGET` is refused with the counts named; the source keeps its last-good catalogue and records the error, so a `feed_stale` alert carries the numbers.

- `GET /api/policies/{id}/history`, `GET /api/rules/{id}/history`: recorded revisions, newest first.
  Both accept `limit` (1–100, default 20; malformed values return 400) and `summary=true`, which omits full specs and instead reports each revision's top-level fields that changed relative to the previous one (`changed`, `null` for the oldest recorded revision).
  Policy summaries return `{revision,actor,at,changed}`; rule summaries return `{id,enabled,expires_at,at,actor,changed}`.
  The default form returns each revision's full spec.

Policies store frozen specs with optional `feed` provenance.
Complete policy reads — `GET /api/policies` (default form), `GET /api/policies/{id}`, MCP `list_policies` with `{"detail":"full"}` and MCP `get_policy` — return each policy's `built_in` flag and its `applications` assignments (`site_id`, `source_cidrs`, `priority`) alongside `id`, `revision`, `spec`, `created_by`, `updated_by`, `client_risk_zero_weights_notice` and `community_selection_notice`, with any compact `community_selection_offer`, so an agent can read assignments and offered changes without per-policy callbacks.
The rule list, mode names and preview query of that offer are on `GET /api/policies/{id}` and MCP `get_policy` only.
The MCP `list_policies` default and `GET /api/policies?summary=true` return the compact `{id, name, mode, revision, created_by, updated_by, built_in_key, built_in, applications, counts, client_risk_zero_weights_notice, community_selection_notice}` rows without `spec`, plus any compact `community_selection_offer` (see [Policy reads and summaries](17-policy-api.md) and [Community mitigations](15-community-mitigations.md)).
Ordinary saves preserve those snapshots.
Policy writes accept `refresh_rule_ids:[id]` to refresh only selected rules, or `refresh_rules:true` for all selected snapshots; a save may also carry a native rule's replacement definition inline as `rule_updates:[{rule_id, spec}]` alongside that refresh, so editing the rule and publishing it into the policy is one candidate and one simulation receipt.
Send the complete policy input and its current `revision`.
A spec read from `GET /api/policies` (or its single-policy and full MCP forms) can be sent back unchanged: each group's expanded `rules` array is accepted verbatim and `rule_ids` are derived from its `rule_id` entries (an explicit `rule_ids` list wins when both are present; other entry content is read-only echo, and snapshots are re-resolved from the library or frozen copies).
Removed entries/sources retain published copies but cannot supply a refresh.
Official sync atomically updates enabled policies with `update_mode: "follow"` (their `selection`, `recommended` or `all`, chooses the adopted official set, with the rules a policy already has first within the 100-rule limit, and a retired rule is replaced in place by its named successor); pinned policies and custom sources retain their copies; an update never takes rules away from an existing policy, and the Recommended set is offered on policy reads instead.
Changed catalogue definitions invalidate existing MCP simulations.
Simulate the exact policy write, including refresh fields, before executing it.
Catalogue reads use the existing MCP read permission.
See [format, limits and compatibility](../rule-feeds.md).
- `GET /api/rules` returns complete custom rule records by default (`id`, `site_id`, `spec`, `enabled`, `expires_at`, `revision`, `created_at`, `updated_at`, `created_by`, `updated_by`, `status`); `summary=true` omits the spec and returns `id`, `site_id`, `name`, `action`, `status`, `enabled`, `expires_at`, `revision`, `created_by` and `updated_by`.
  `created_by` is the actor that created the rule and `updated_by` is the actor of the stored `revision` (an administrator name or `agent-key:<id>`).
  Both forms also carry the rule's effectiveness verdict: `effective` (whether the rule is applied to its application's traffic), `effective_scope` (`all`, `some` or `none`), `effective_source` (`standalone_rule`, `assigned_policy`, `emergency_rule` or `mixed`), `effective_reason` (`assigned_policy`, `policy_mode_off`, `scoped_policy`, `not_activated` or empty) and `effective_policies` (each assigned policy's `id`, `name`, `mode`, `source_cidrs` and whether its groups select the rule).
  Assigned policies replace standalone rule activation for the clients they cover: when the policy does not select the rule and covers every client, the verdict is `effective: false` with `effective_reason: "assigned_policy"`.
  Scoped assignments are listed in `source_cidrs` and make the rule effective for `some` clients when other clients still use the standalone activation.
  `POST /api/rules/{id}/activate` returns the same verdict with `activated`, `action`, `in_effect`, `policy_bound` and a `message` whenever standalone activation does not apply to every client.
  MCP `list_rules` returns the summary by default and the complete records with `{"detail":"full"}`.
  The workspace holds at most 1000 rules (100 per application), so the summary stays bounded while the complete records grow with their specs.

