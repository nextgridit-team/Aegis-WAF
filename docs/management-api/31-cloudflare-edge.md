## Cloudflare edge connection

These routes manage the connection Aegis uses to enforce its own blocks at Cloudflare's edge and the blocklist and allowlist shared with Cloudflare.
Session/CSRF or the matching MCP scope applies; the test route, preview, writes and sync require Configuration, and reads require Read.
They do not require rule simulation.
The connection test and the connection save call Cloudflare read endpoints only; saving or syncing the blocklist, changing the automatic block mode, switching Under Attack mode and disconnecting call the Cloudflare lists, custom-rules and security-level endpoints to create, update or remove only the IP list, per-zone custom rule and zone security level Aegis changed.
Aegis also enforces the saved blocklist itself for the chosen applications, so blocking continues when Cloudflare cannot be reached.
The stored token, the selected applications and the blocklist state belong to this deployment and are not part of the configuration export bundle.

Required token permissions, shown in the dashboard with a link to create the token:
Zone → Zone → Read (find the zones that hold the applications), Zone → DNS → Read (tell whether a hostname is proxied), Zone → Zone WAF → Edit (write the block rule when blocks are sent), Zone → Zone Settings → Edit (switch a zone to Under Attack mode in an emergency) and Account → Account Filter Lists → Edit (create and maintain the Aegis blocklist).
A certificate DNS-01 token is separate and is never reused as the connection token; the owner pastes a token created with these permissions.

- `GET /api/cloudflare`: returns `{configured, account_id, account_name, token_status, token_expires_on, verified_at, revision, application_ids, applications, required_permissions, create_token_url, block_group_ids, allow_group_ids, allowlist_only, blocklist_entry_count, blocklist_synced_at, blocklist_sync_error, address_groups, auto_block_mode, auto_blocks, auto_block_active_count, auto_block_hourly_count, auto_block_max_active, auto_block_max_per_hour, auto_block_warning, under_attack, under_attack_warning}`.
  An unconfigured installation returns `configured:false`, revision `0` and empty lists.
  Each `required_permissions` entry is `{key, name, purpose, prefilled}`, where `prefilled` is true when `create_token_url` pre-selects that permission in Cloudflare's token form.
  `create_token_url` is Cloudflare's token creation link with the token name `Aegis` and the permissions Cloudflare's template link accepts filled in; a permission with `prefilled:false` must be added by hand, and the form still has to be scoped to the account and zones.
  Each application object is `{site_id, name, hostnames, proxied, zone_id, zone_name}` and records the last verified proxied state.
  Each address group choice is `{id, name, description, object_count}`.
  `blocklist_entry_count` is the number of entries Aegis last pushed to the Cloudflare list; `blocklist_sync_error` explains a failed sync while Aegis keeps blocking locally.
  `auto_block_mode` is `off`, `watch` or `on`; `auto_blocks` lists up to 100 active automatic entries as `{address, reason, sent, expires_at, created_at}` where `sent` is false in watch mode or when an entry was recorded in watch mode; `auto_block_active_count` and `auto_block_hourly_count` count active entries and entries added in the last hour against the fixed `auto_block_max_active` and `auto_block_max_per_hour` limits, and `auto_block_warning` carries the shared-address warning.
  `under_attack` lists the zones Aegis currently switches as `{zone_id, zone_name, previous_level, confirmed, started_at, started_by, expires_at, error}`; `confirmed` is false until Cloudflare accepted the change and `error` holds the last Cloudflare failure, and `under_attack_warning` carries the whole-zone warning.
  The API token is never returned and has no read-back field.
- `POST /api/cloudflare/test`: `{api_token}` tests a pasted token, or an empty or omitted `api_token` retests the stored connection token.
  It calls Cloudflare read-only: verifies the token, lists accessible zones and probes the required permissions on the zones and account those applications use, then reads DNS records to classify each application.
  Returns 200 with `{ok, token_status, token_expires_on, account, permissions, applications, problems, create_token_url}` so a missing permission or an expired token is explained instead of hidden; `create_token_url` is the same pre-filled token link the read view returns.
  `permissions` lists each required permission with status `ok`, `missing` or `unchecked` and a detail sentence; `applications` lists each application with per-host statuses (`proxied`, `not_proxied`, `no_dns_record`, `not_in_zone`, `zone_inactive`, `dns_unavailable`, `not_checked`).
  `ok` is true only for an active token, every permission present, a single Cloudflare account and at most 500 accessible zones.
  The token must reach exactly one Cloudflare account; a token that reaches several returns `ok:false` naming the accounts and the save refuses it.
  Cloudflare outages, rate limits (429) and server errors return 502; redirects are refused and each response is bounded to 2 MiB, with the whole check bounded to 15 seconds.
  Audits `cloudflare.connection.tested` or `cloudflare.connection.test_failed`.
- `PUT /api/cloudflare`: `{api_token, application_ids, revision}` connects Cloudflare or updates the selection.
  `api_token` is required when no connection exists; omitted or empty on an existing connection keeps the stored token, and a new value rotates it.
  The token must match the Cloudflare API token format (20–256 characters, no `Bearer ` prefix).
  The server repeats the read-only test before saving and refuses with 400 naming the problems when it is not `ok`.
  `application_ids` is a sorted list of at most 512 unique positive application ids; every selected application must exist and be proxied by Cloudflare, because blocks at Cloudflare have no effect on a DNS-only or unmanaged hostname.
  `revision` must equal the current revision (`0` for the first save) or the request returns 409.
  Stores the token encrypted with the external application key using AES-GCM and rotates it with the key-rotation drain, stores the verified account, replaces the application selection and refreshes the per-zone rule hostnames when a blocklist is configured.
  Audits `cloudflare.connection.saved` and returns the saved read view.
- `POST /api/cloudflare/blocklist/preview`: `{block_group_ids, allow_group_ids, allowlist_only}` previews a blocklist change without saving.
  Requires a configured connection and returns 200 with `{allowlist_only, entries, entry_count, added, removed, added_count, removed_count, warning}`.
  `entries` is the full entry list the Cloudflare IP list would hold; `added` and `removed` compare it with the entries Aegis last applied.
  `block_group_ids` and `allow_group_ids` name address groups (at most 128 each, unique positive ids); an allowlist address wins over a block and is never sent to Cloudflare.
  With `allowlist_only` the list holds the allowlist itself and the rule blocks every other address; at least one allowlist group is required and `warning` carries the lockout warning.
  A selection that expands to more than 10000 entries is refused with 400.
- `PUT /api/cloudflare/blocklist`: `{block_group_ids, allow_group_ids, allowlist_only, revision}` saves the shared blocklist and allowlist.
  `revision` must equal the current connection revision or the request returns 409; the save bumps it.
  Validates the same group selection as the preview and refuses a missing connection with 409, an unknown group with 400, and allowlist-only without an allowlist group with 400.
  Aegis blocks the selected entries for the chosen applications itself right away; the Cloudflare IP list and the per-zone custom rule are then created or updated from Aegis's saved selection.
  Only the list and rules Aegis created are touched; a list already present in the account that Aegis did not create is reported with 409 and nothing at Cloudflare changes.
  When Cloudflare cannot be reached the save still succeeds locally, `blocklist_sync_error` explains the failure and the entries are repaired by a later save, sync or the periodic repair once Cloudflare answers.
  Audits `cloudflare.blocklist.saved` and returns the saved read view.
- `POST /api/cloudflare/blocklist/sync`: `{}` asks Aegis to repair the Cloudflare copy from its saved selection.
  Reads the account lists and the per-zone custom rules, adds or removes only the list items that differ, repairs a modified or missing Aegis rule and deletes Aegis rules for zones no longer selected.
  Missing permissions, an invalid token, a rate limit or an outage returns 502 and records the reason in `blocklist_sync_error` while Aegis keeps blocking locally; a concurrent operation returns 409.
  Audits `cloudflare.blocklist.synced` or `cloudflare.blocklist.sync_failed` and returns the read view.
  The background repair worker calls the same operation periodically without an audit row on each attempt.
- `PUT /api/cloudflare/auto-blocks`: `{mode, revision}` sets the automatic edge block mode to `off`, `watch` or `on`.
  `revision` must equal the current connection revision (`0` for the first change after connecting) or the request returns 409, and a missing connection returns 409.
  An unknown mode returns 400.
  `off` is the default and records and sends nothing; `watch` records what would have been sent without sending it; `on` adds active automatic entries to the Aegis Cloudflare list and removes them when they end.
  Only real Block-mode refusals from a per-client or per-endpoint flood block, a temporary block with source addresses and the client-risk block tier become entries; each entry carries an end time and is filtered against private and Cloudflare addresses, the owner's addresses, trusted proxies and exemptions, policy allowlists and the shared allowlist, and nothing is recorded unless the request arrives from a configured trusted proxy and the application resolves the visitor from the `CF-Connecting-IP` header.
  At most 60 new entries are added per hour and 1000 are kept at once, and manual list entries take precedence when the shared list is near its 10000-entry limit.
  Switching to `off` deletes the recorded entries; switching to `watch` stops sending and removes sent entries from the Cloudflare list; `on` also creates or repairs the Aegis list and rule even without a manual blocklist, and a Cloudflare failure records `blocklist_sync_error` while the local entries stay.
  Audits `cloudflare.auto_blocks.saved` and returns the saved read view.
- `PUT /api/cloudflare/under-attack`: `{zone_id, ttl_seconds, revision}` turns on Cloudflare Under Attack mode for one zone until the end time.
  `zone_id` must be the zone of an application taking part; `ttl_seconds` is 60–86400; `revision` must equal the current connection revision or the request returns 409, and a missing connection returns 409.
  Reads the zone's current Cloudflare security level (`off`, `essentially_off`, `low`, `medium`, `high`), stores it as `previous_level`, switches the zone to `under_attack` and sets `expires_at`.
  Repeating the call for a zone Aegis already switched replaces its end time and keeps the stored earlier level, even when the zone's level was changed by hand meanwhile; at most 50 zones may be switched at once, otherwise the request returns 409 `too_many`.
  A zone already in Under Attack mode that Aegis did not switch returns 409 `conflict`, because Aegis does not guess the earlier level to restore.
  A missing Zone Settings Edit permission or an invalid token returns 502 naming the missing permission and leaves no switch; Cloudflare outages, rate limits and other write failures return 502 and keep a pending switch (`confirmed:false`) with `error` set for the background worker to finish or restore.
  Audits `cloudflare.under_attack.enabled` and returns the saved read view.
- `DELETE /api/cloudflare/under-attack`: `{zone_id, revision}` restores the stored security level now and removes the switch.
  `revision` must equal the current connection revision or the request returns 409; a missing connection or a zone without a switch returns 409.
  It switches the zone back only when its current level is `under_attack`; a level changed by hand at Cloudflare is left in place and only the switch is removed.
  A Cloudflare failure returns 502, keeps the switch and records `error` for the background worker to retry.
  Audits `cloudflare.under_attack.cancelled` and returns the saved read view.
  The background worker restores expired switches (auditing `cloudflare.under_attack.restored`), finishes pending switches, repairs an active switch changed by hand back to Under Attack mode, and retries failures; disconnecting restores every switch before removing the connection and keeps the connection if that restore fails.
  Enabling, restoring, disconnecting and the background worker take one Cloudflare operation lock, so a second one running at the same time returns 409 `conflict` and can be retried; a switch whose row is removed before Cloudflare accepts the change also returns 409.
- `DELETE /api/cloudflare`: `{revision}` disconnects and holds the same operation lock from the switch restore through the connection delete, so a switch operation running at the same time returns 409 `conflict` and can be retried.
  Deletes only the stored connection when the revision matches, otherwise returns 409 when the connection changed or was already removed.
  When Aegis created a list or custom rules, it first removes those resources at Cloudflare (matching only resources it stored or marked as its own) and keeps the connection if that cleanup fails so it can be retried; otherwise it makes no Cloudflare request.
  Returns `{removed:true}` and audits `cloudflare.connection.removed`.
