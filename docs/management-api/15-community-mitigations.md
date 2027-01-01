## Policy-owned community mitigation selection

Policy `spec.community_mitigations` accepts `{ "enabled": true, "mode": "inherit", "update_mode": "pinned", "selection": "recommended", "rule_ids": [1, 2], "technologies": ["php"] }`.
`selection` applies to following policies: `recommended` (the default for new following policies) adopts the official feed's curated `selection.recommended` list, while `all` adopts every active official rule; both stay capped at 100.
When the feed carries more rules than a policy may hold, the rules the policy already has come first and the remaining room is filled in feed order.
Existing following policies without a stored choice keep `all` on upgrade and after later syncs; the update never takes rules away from an existing policy, and `recommended` is offered, not applied.
Omitting `selection` on an existing following policy keeps its stored choice; a stored policy from before the field keeps its historical all-available behaviour until migrated.
Pinned policies ignore `selection` and store an empty value.
These IDs must reference available catalogue rules or existing frozen catalogue copies.
Disable with `enabled:false` while retaining IDs to preserve the selection.
Enable requires at least one rule; at most 100 policy rules apply.
Responses contain `enabled`, `mode`, `update_mode`, `selection` (when following) and versioned `rules` with provenance.
Sending that `rules` array back verbatim is accepted: `rule_ids` are derived from its `rule_id` entries, an explicit `rule_ids` list wins when both are present, and other entry content is read-only echo.
Omission on an existing policy preserves its community selection; new custom policies default off.
Legacy feed-derived group rules retain their scopes and obey an explicit community selection/switch; native groups remain independent.
Community `mode` accepts `inherit` (follow policy), `observe` or `block`; policy Observe/Off caps enforcement.
Omitted mode preserves the existing value on update and defaults to `inherit` on creation or historical revisions.
Native rules retain their frozen `action`, downgraded to Observe by policy Observe and skipped by policy Off.
A Block policy never promotes a native Observe rule.
`technologies` optionally names the protected application's stack with 1–64 byte labels (at most 16, no duplicates); catalogue guards published as technology-scoped enforce only when a matching label applies and observe otherwise.
An application's own `technologies` labels take precedence for its traffic; the policy's labels remain the fallback for an application that carries none.
Omitted `technologies` preserves the stored selection on update; an explicit empty list clears it.
In follow mode, submitting `rule_ids` without an official rule keeps that rule deselected: responses record the `deselected` IDs, the next sync re-applies the catalogue without resurrecting them, and re-selecting the rule clears the record.
`POST /api/rule-feeds/{id}/sync` reports `rules_added` and `rules_updated` catalogue rule ids alongside `synced`, `policies_updated` and `rules_deselected`; changed rules also appear as `feed.rule_added` or `feed.rule_updated` entries in the change feed.
A following policy's retired rule is replaced in place by its successor's current snapshot (a duplicate successor is dropped) and audited as `policy.feed_rule_retired` with resource `<policy id> <old entry id> -> <new entry id>`.
Use `refresh_rule_ids` to refresh selected mitigation snapshots, or `refresh_rules:true` to refresh all selected library snapshots.
`update_mode` accepts `pinned` (default on creation) or `follow` (the selected official set, including future additions, revisions, retirements and withdrawals).
Omission preserves the existing update mode.
Following fills the official selection from the current catalogue; other selected sources remain pinned.
Disabled selections stay disabled.
Rollback and official-source removal pin followers.
All-selection alone is a UI bulk selection of the current catalogue.
MCP policy writes still require exact-candidate simulation.
The shipped baseline enables and follows the recommended official set; the one-time selection upgrade gives following policies without a stored selection `all` and is audited as `policy.feed_selection_migrated`.
A policy an earlier update moved to `recommended` carries `community_selection_notice: true` on policy reads until an operator chooses; nothing changes its stored selection again on its own.
The moved marker is stored durably in `policy_notice_decisions` (notice `community_selection_moved`) from the migration audit rows while they exist, so audit log cleanup never hides the notice; a new installation never carries the marker or the notice.
`POST /api/policies/{id}/community-selection-notice/keep-recommended` with body `{revision}` remembers the choice as `keep_off` under notice `community_selection_migrated` without changing the stored policy or its revision, and audits `policy.community_selection_kept`.
Saving the policy with `selection: "all"` through `PUT /api/policies/{id}` records `restore_defaults` under the same notice in the same transaction; a normal save that keeps `recommended` records `keep_off`.
A following policy still on `all` carries `community_selection_offer`: `{recommended_count, rules_that_would_go_count}` on every collection read (`GET /api/policies` in both forms, MCP `list_policies`), and `{current, recommended, recommended_count, rules_that_would_go_count, rules_that_would_go:[{rule_id, entry_id, name}], preview:{available, query}}` on `GET /api/policies/{id}` and MCP `get_policy`.
`rules_that_would_go_count` is the number of rules the policy has that `recommended` would remove and `recommended_count` is the size of the Recommended set; the rule list, mode names and preview query stay out of the list reads.
A one-time upgrade migrates complete official selections (including the frozen 95-rule legacy set); custom subsets and scoped groups remain pinned.
Automatic changes have policy revisions/history, configuration-version invalidation and audit events.
Package or execution-capacity failures abort the whole update and expose a feed error.
Feed workers check every 12 hours and within 30 seconds of a newly due check; snapshots normally propagate in two seconds.

### Curated managed sets and sensitivity

`POST /api/signature-sets` retains `{id}` for loading the current bundled set.
Alternatively send `{name,source_set_id,selected_rule_ids:[942100]}` to create a compiled, immutable curated artifact from one installed original source.
Do not combine `id` and curation fields.
At least one unique selectable detection ID is required, at most 4096; setup/scoring/control IDs are not selectable.
Nested curated sources are rejected.
Creation is idempotent for identical name/source/selection and capped at 64 curated artifacts.
It uses administrator session/CSRF or existing MCP `enforce` scope and audits `signature_set.curated`; creation alone changes no policy.

Set summaries include nullable `curation:{source_set_id,source_version,source_digest,selected_rule_ids}`.
Inventory entries include `selectable`; curated inventories contain the chosen detections plus retained support entries.
Stored `rule_count` retains its source-file ID accounting.
Normal APIs omit raw directive files.
`GET /api/signature-sets/{id}/updates` returns `{source,available,changed_rule_ids,removed_rule_ids}`; changes conservatively mean selected rules affected by changed detector files, retained helper files or shared data in the current newer bundled source.
Reads require authenticated management access or MCP `read`.
Review/save creates another artifact and requires an explicit policy update to adopt it.

Sensitivity is frontend-only and adds no writable policy field.
Presets (paranoia/inbound/outbound) are Relaxed 1/10/10, Standard 1/5/4, Elevated 2/5/4, Aggressive 3/3/3 and Maximum 4/2/2.
Custom values remain supported.
Policy mutation simulation requirements and Observe caps are unchanged.

