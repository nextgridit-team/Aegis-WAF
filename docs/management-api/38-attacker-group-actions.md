## Attacker-view group actions

A group action answers one attacker-view group with **slow down**, **check the browser** or **block**, with an end time. It applies to an explicit list of addresses and applications recorded when it is created; addresses that join the group later are offered separately and never added silently.
`POST /api/attacker-group-actions/preview` (required scope `evidence`, no simulation receipt) shows the effect before anything changes, and the mutations require the `enforce` scope with the same exact-candidate simulation receipt as `POST /api/temporary-blocks`.

- `POST /api/attacker-group-actions/preview`: body `{action, addresses, site_ids, minutes?}`.
  `action` is `slow`, `challenge` or `block`; `addresses` are up to 50 single addresses from the group; `site_ids` names the applications; `minutes` is one of `1`, `5`, `15`, `30` or `60` (default `30`).
  Response: `{action, minutes, address_limit, default_ttl_seconds, max_ttl_seconds, addresses, selected_count, normal_use_count, signed_in_count, left_out, applications, limit_exceeded}`.
  Each entry in `addresses` is `{address, selected, normal_use, signed_in, requests, got_through, blocked}`: `normal_use` marks an address with a request the application answered (not blocked) or a signed-in session, and such addresses are `selected` false by default; `selected_count` counts the default selection.
  `left_out` lists addresses that can never be part of an action with their reason: `operator_address` (the configured local address or a local address object), `known_proxy` (trusted proxies or Cloudflare's published ranges), `trusted_address` (exemptions, allowlists, selected address objects and policy allow lists), `own_network` (private, loopback, link-local, multicast, special-purpose) or `invalid_address`.
  `address_limit` is `16` and `limit_exceeded` is true when the eligible addresses exceed it.
- `POST /api/attacker-group-actions`: body `{action, addresses, site_ids, ttl_seconds?, reason, signs?, confidence?, why?}`.
  `ttl_seconds` is 60–86400 and defaults to 3600 (1 hour); `reason` is required, 1–500 readable bytes; `addresses` holds 1–16 single addresses (the same bound as one temporary block's source list); `site_ids` holds 1–100 applications.
  A trusted, operator, own-network, known-proxy or invalid address is refused with 400 and is never stored. A scope-limited caller, administrator or key may name only its own applications. An application may hold at most 20 active group actions.
  One action is recorded with one `attacker_group_action.created` audit entry whose resource names the action, the group, the reason, the person and the end; nothing inside the assigned policy changes.
  Requires `enforce` scope with a simulation receipt. A tighten-only key is bounded by its `max_exclusion_seconds` and its `max_active_blocks` cap, and one group action counts as many blocks as it has addresses against that cap.
  Response: the action view `{id, action, reason, created_by, created_at, expires_at, extended_at?, extended_by?, ended_at?, ended_by?, status, remaining_seconds, addresses, removed_addresses?, sites, address_count, group}`.
- `POST /api/attacker-group-actions/{id}/extend`: body `{ttl_seconds?}` (default 3600).
  Moves the end later by `ttl_seconds`, never beyond 24 hours from when the action was created; an ended or expired action returns 409. Requires `enforce` with a simulation receipt; a tighten-only key may extend only its own action and within its lifetime cap. Audits `attacker_group_action.extended`.
- `POST /api/attacker-group-actions/{id}/end`: body `{}`.
  Ends the whole group with one call: its enforcement stops immediately and every address is released at once. An ended or expired action returns 409. Requires `enforce` with a simulation receipt; a tighten-only key may end only its own action. Audits `attacker_group_action.ended`.
- `POST /api/attacker-group-actions/{id}/members/remove`: body `{address}`.
  Takes one address out of an active action (the member row stays as history and appears in `removed_addresses`). A missing active address returns 404; a tighten-only key may change only its own action. Requires `enforce` with a simulation receipt. Audits `attacker_group_action.member_removed`.
- `POST /api/attacker-group-actions/{id}/members`: body `{addresses}`.
  Adds explicit addresses that joined the group later, keeping the 16-address cap, the left-out exclusions, the active-action state and the tighten-only caps; a previously removed address may be added back. Requires `enforce` with a simulation receipt; a tighten-only key may change only its own action. Audits `attacker_group_action.members_added`.
- `GET /api/attacker-group-actions` (optional `site_id`): newest rows first, active actions ahead of ended history, at most 200 rows; a scoped key or administrator sees only actions that reach its own applications. Requires `read` scope.

How each action is enforced on the request path, reusing existing mechanisms only:

- `block` uses the temporary-block overlay refusal path: a matching request is answered 403 with the `temporary_block` and per-action `group_action:<id>` signals.
- `slow` charges the existing per-client flood limiter with the tighten-only browsing floor (5 requests per second, burst 10) for that address and application; a refused request is answered 429 with `Retry-After: 1` and the `group_slow_down` and `group_action:<id>` signals. Shared rate-state failure answers 503 `group_slow_down_unavailable`, as the enforcing flood control does.
- `challenge` routes the request through the existing bot-challenge and clearance flow (HTTPS and reliable client identity required, an existing clearance lets the request through); the refused request carries the `group_challenge_required` and `group_action:<id>` signals. It works even when the application's policy has bot challenges off, using the challenge settings' defaults.

The membership, the end time and the action kind are rechecked on the request path, so an ended or expired action stops matching at once without a policy edit. The management listener never evaluates application overlays.
`GET /api/action-report?kind=group_action&id=<id>` (`get_action_report`) reads what the action stopped and whom it hit from the retained access logs, like a temporary block.
