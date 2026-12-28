## Cloudflare edge connection

These routes manage the connection Aegis uses to enforce its own blocks at Cloudflare's edge.
Session/CSRF or the matching MCP scope applies; the test route and writes require Configuration, and reads require Read.
They do not require rule simulation.
Stage 1 is read-only at Cloudflare: the test and the save both call only Cloudflare read endpoints and create, change or delete nothing there.
The stored token and the selected applications belong to this deployment and are not part of the configuration export bundle.

Required token permissions, shown in the dashboard with a link to create the token:
Zone → Zone → Read (find the zones that hold the applications), Zone → DNS → Read (tell whether a hostname is proxied), Zone → Zone WAF → Edit (write the block rule when blocks are sent) and Account → Account Filter Lists → Edit (create and maintain the Aegis blocklist).
A certificate DNS-01 token is separate and is never reused as the connection token; the owner pastes a token created with these permissions.

- `GET /api/cloudflare`: returns `{configured, account_id, account_name, token_status, token_expires_on, verified_at, revision, application_ids, applications, required_permissions, create_token_url}`.
  An unconfigured installation returns `configured:false`, revision `0` and empty lists.
  Each application object is `{site_id, name, hostnames, proxied, zone_id, zone_name}` and records the last verified proxied state.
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
  Stores the token encrypted with the external application key using AES-GCM and rotates it with the key-rotation drain, stores the verified account, and replaces the application selection.
  Audits `cloudflare.connection.saved` and returns the saved read view.
- `DELETE /api/cloudflare`: `{revision}` disconnects.
  Deletes only the stored connection and application selection when the revision matches, otherwise returns 409 when the connection changed or was already removed.
  In this stage nothing is created at Cloudflare, so disconnect makes no Cloudflare request and changes nothing there.
  Returns `{removed:true}` and audits `cloudflare.connection.removed`.
