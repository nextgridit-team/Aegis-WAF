## Cloudflare edge connection

These routes manage the connection Aegis uses to enforce its own blocks at Cloudflare's edge and the blocklist and allowlist shared with Cloudflare.
Session/CSRF or the matching MCP scope applies; the test route, preview, writes and sync require Configuration, and reads require Read.
They do not require rule simulation.
The connection test and the connection save call Cloudflare read endpoints only; saving the blocklist, syncing it and disconnecting call the Cloudflare lists and custom-rules endpoints to create, update or remove only the IP list and per-zone custom rule Aegis created.
Aegis also enforces the saved blocklist itself for the chosen applications, so blocking continues when Cloudflare cannot be reached.
The stored token, the selected applications and the blocklist state belong to this deployment and are not part of the configuration export bundle.

Required token permissions, shown in the dashboard with a link to create the token:
Zone → Zone → Read (find the zones that hold the applications), Zone → DNS → Read (tell whether a hostname is proxied), Zone → Zone WAF → Edit (write the block rule when blocks are sent) and Account → Account Filter Lists → Edit (create and maintain the Aegis blocklist).
A certificate DNS-01 token is separate and is never reused as the connection token; the owner pastes a token created with these permissions.

- `GET /api/cloudflare`: returns `{configured, account_id, account_name, token_status, token_expires_on, verified_at, revision, application_ids, applications, required_permissions, create_token_url, block_group_ids, allow_group_ids, allowlist_only, blocklist_entry_count, blocklist_synced_at, blocklist_sync_error, address_groups}`.
  An unconfigured installation returns `configured:false`, revision `0` and empty lists.
  Each application object is `{site_id, name, hostnames, proxied, zone_id, zone_name}` and records the last verified proxied state.
  Each address group choice is `{id, name, description, object_count}`.
  `blocklist_entry_count` is the number of entries Aegis last pushed to the Cloudflare list; `blocklist_sync_error` explains a failed sync while Aegis keeps blocking locally.
  The API token is never returned and has no read-back field.
- `POST /api/cloudflare/test`: `{api_token}` tests a pasted token, or an empty or omitted `api_token` retests the stored connection token.
  It calls Cloudflare read-only: verifies the token, lists accessible zones and probes the required permissions on the zones and account those applications use, then reads DNS records to classify each application.
  Returns 200 with `{ok, token_status, token_expires_on, account, permissions, applications, problems, create_token_url}` so a missing permission or an expired token is explained instead of hidden.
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
- `DELETE /api/cloudflare`: `{revision}` disconnects.
  Deletes only the stored connection when the revision matches, otherwise returns 409 when the connection changed or was already removed.
  When Aegis created a list or custom rules, it first removes those resources at Cloudflare (matching only resources it stored or marked as its own) and keeps the connection if that cleanup fails so it can be retried; otherwise it makes no Cloudflare request.
  Returns `{removed:true}` and audits `cloudflare.connection.removed`.
