## Temporary per-application blocks

A temporary block is a short-lived enforcement overlay for one or more applications.
It applies on top of any assigned policy without changing that policy's revision, rule groups or community selection, and it never affects the management listener, dashboard, sign-in or management API.
Each block matches requests for its application when every supplied condition matches: at least one of `source_cidrs` (up to 16 CIDRs, matched against the resolved client address) or `path_prefix` (normalized path prefix, at most 1024 bytes) is required.
`ttl_seconds` is 60–86400 (24 hours); `reason` is required, 1–500 bytes after trimming.
At most 20 active temporary blocks may exist per application.

An application selector is required and must be exactly one of:
- `site_id` — one application id.
- `site_ids` — up to 100 application ids, deduplicated in input order; every id must exist.
- `all_applications: true` — every application the caller may manage: the key's or administrator's `application_scope` when set, and every application in the workspace otherwise.

A call creates one block row per resolved application inside one transaction, all with the same conditions, reason and transaction-time expiry.
Each row audits its own `temporary_block.created` event and is cancelled independently by its own returned id.
A tighten-only key reaches only its own applications, and every row it creates counts against its `max_active_blocks` cap.

- `GET /api/temporary-blocks` (optional `site_id` filter): newest rows first, active blocks ahead of ended history — `{id, site_id, source_cidrs, path_prefix, reason, created_by, created_at, expires_at, cancelled_at, cancelled_by, status, remaining_seconds}`.
  `status` is `active`, `expired` or `cancelled`; `remaining_seconds` is nonzero only while active.
  Requires the MCP `read` scope.
- `POST /api/temporary-blocks`: body `{site_id | site_ids | all_applications, source_cidrs, path_prefix, ttl_seconds, reason}`.
  One resolved application returns `{id, site_id, expires_at, status:"active"}`; several return `{blocks:[{id, site_id, expires_at, status:"active"}], count, expires_at, status:"active"}`.
  The call audits `temporary_block.created` for each created block, bumps configuration once and starts blocking matched application traffic on the next snapshot refresh.
  Requires the MCP `enforce` scope with the usual exact-candidate simulation receipt; MCP may also call the `block_temporary` tool with the same input.
- `POST /api/temporary-blocks/{id}/cancel`: body `{}`.
  Stops an active block early, audits `temporary_block.cancelled` and returns `{id, site_id, status:"cancelled"}`.
  A missing id returns 404; an already ended block returns 409 `temporary block is not active`.
  Requires the MCP `enforce` scope with a simulation receipt; MCP may also call `cancel_temporary_block`.

A full scoped native rule (virtual patch or source block) can be attached to one application on the same overlay layer as an emergency rule; see `26-emergency-rules.md`.

Expiry is automatic: the request path stops matching at `expires_at` even before a refresh, and the background refresh sweep records one `temporary_block.expired` audit event per block and removes it from the next snapshot.
The management listener never evaluates application overlays, so a block naming any address or path (including loopback or `/`) leaves management access reachable.
Tighten-only keys may place blocks up to their exclusion-lifetime cap and within their active-block cap, and may cancel only blocks they created.
`simulate_rule_impact` test payloads and `explain_request` evaluate the overlay as the `temporary_block` layer: a matched request answers block with status 403, and a path condition whose client path is not captured is reported as an unknown.
`simulate_rule_impact` also reports `applications`, one entry per evaluated or candidate-changed application with `site_id`, `name`, `sampled_requests`, `sampled_clients`, `judged_requests`, `previously_allowed`, `newly_blocked`, `newly_blocked_clients`, `newly_unblocked`, `newly_unblocked_clients`, `unknown`, `tests_passed` and `tests_failed`, so a multi-application block shows each application's affected ordinary traffic and the distinct clients that traffic came from.
