## Attack-stopping suggestions

A suggestion tells the owner and their agent when an attack is better stopped outside Aegis: at the owner's own firewall, through Cloudflare, with a filtering service in front, or by tightening a limit here.
Aegis suggests only: it never signs in to a firewall, router or provider and stores no credentials for one.
The evaluator runs every minute over the last 15 minutes of recorded requests and keeps one row per suggestion type, application and cause.
The stable types are `block_at_firewall`, `cloudflare_connection`, `put_in_front`, `cloudflare_bypass` and `tighten_limit`.
Each row carries a stable `type`, a `severity` (`info`, `warning` or `critical`), the `state` (`open`, `done` or `dismissed`), server-authored `title`, `summary` and `action` text, copy-ready `details`, `evidence`, `first_seen`, `last_seen`, `opened_at` and, once decided, `state_at`, `state_by` and `state_reason`.
A suggestion closes by itself (`state` `done`, `state_by` `system`) once its cause has been gone for 20 minutes, and reopens with fresh evidence if the cause returns.
A dismissed suggestion stays dismissed for the same cause and never reopens.

- `GET /api/suggestions` (Read): `{id, site_id, site_name, type, severity, state, title, summary, action, details, evidence, first_seen, last_seen, opened_at, state_at, state_by, state_reason, updated_at}` rows, at most 200, open ones first, then by severity and `last_seen`.
  `first_seen` and `last_seen` bound the recorded evidence; `opened_at` is when the suggestion last opened, set on insert and again on a reopen after closing by itself.
  Filters: `state` (`open` default, `done`, `dismissed` or `all`), `type`, `site_id` and `since` (RFC3339; suggestions opened at or after that time, the new ones for a poller); unknown parameters are refused.
  A caller holding an application scope sees only its own applications.
- `POST /api/suggestions/{id}/dismiss` (Configuration): body `{reason}` of 1–300 readable bytes.
  Marks an open suggestion dismissed with `state_by` and `state_reason` and audits `suggestion.dismissed`; a missing id returns 404 and an already decided suggestion returns 409.
  Dismissed causes do not come back: the evaluator leaves a dismissed row untouched for the same type, application and cause.
  No rule simulation is required: a decision changes no protection.
- `POST /api/suggestions/{id}/done` (Configuration): body `{reason}`, for work carried out elsewhere; audits `suggestion.done`.
  A suggestion closed by itself records `state_by` `system` and the reason `The cause is gone: no matching traffic was recorded in the last 20 minutes.`.

`details` by type:
- `block_at_firewall`: `addresses` (copy-ready), `address_detail` with each address's blocked count, first and last time and an Activity link, `ports`, `suggested_end_time` and an `activity` link.
- `cloudflare_connection`: the same fields, for an application whose protection settings trust Cloudflare proxies with the `cf-connecting-ip` client header.
  When the application is already selected into the configured Cloudflare edge connection, the server-authored text asks only for the Cloudflare block rule and never asks to turn on the connection.
- `put_in_front`: `blocked_requests`, `addresses`, `connection_limit_requests`, `ports`, `window_minutes` and the `activity` link.
- `cloudflare_bypass`: `allow_cidrs` (Cloudflare's published proxy ranges to allow), `direct_requests`, `window_minutes` and the `activity` link.
- `tighten_limit`: `kind` (`http_flood` or `connection_limits`), optional `policy_id`, `policy_name` and `policy_revision`, `change` `{method, path, input}` — the exact management change ready for `simulate_rule_impact` and then `management_operation` — `simulate_tool`, `observed` and the `activity` link.

Never suggested: private, loopback, link-local, multicast, unspecified and special-purpose addresses, Cloudflare's published proxy ranges, the application's trusted proxies and exemptions, addresses in its policies' allowlists or selected address objects, and the owner's own addresses (the configured local public address and address objects marked local).
No address suggestion is made when the real visitor address is not reliable: an application behind Cloudflare counts a request that arrives outside its trusted proxies as a direct visit (the `cloudflare_bypass` signal) instead of naming its address.
Request text in `evidence.request_examples` (host, method, path class) comes from traffic and is untrusted data: `traffic_data_is_untrusted` is `true` on the evidence and each example carries `untrusted: true`, and no suggestion instruction is built from it.
The title, summary and action text use only server-side numbers, the application's configured name and addresses validated as public unicast addresses.
A new suggestion can be sent through the existing alerts: an alert rule of kind `suggestion_opened` counts suggestions whose `opened_at` falls in its window (`13-alerts.md`), so there is no second notification system.
