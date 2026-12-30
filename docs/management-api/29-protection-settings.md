## Application protection settings

- `GET /api/protection-settings`: rows of `{site_id, name, settings, default}` for every application in the caller's scope, including applications that never saved protection settings.
  `default` is `true` when no row was saved and `settings` carries the built-in defaults, so a caller can tell defaults from a saved configuration; saved rows carry `default: false`.
  Each settings object carries `mode` and `bot_mode` (`off`, `observe` or `block`), `requests_per_second`, `burst`, `site_requests_per_second`, `site_burst`, `block_empty_user_agent`, `client_fingerprinting`, `bot_challenge`, `trusted_addresses`, `flood_exempt_addresses`, `bot_exempt_addresses`, `trusted_proxies`, `client_ip_header` (`x-forwarded-for` by default, or `x-real-ip`/`cf-connecting-ip`), `flood_exempt_cidrs`, `bot_exempt_cidrs` and optional `client_risk`, `field_learning` and `bot_intelligence`.
  See [dashboard and protection](../dashboard.md), [header and CIDR controls](../headers-and-cidrs.md), [bot protection](../bot-protection.md) and [client risk scoring](../client-risk-scoring.md).
- `PUT /api/protection-settings/{id}`: complete replacement settings for one application.
  Modes must be `off`, `observe` or `block`; limits must be positive with bursts at least as large as the matching requests-per-second limit; `trusted_proxies` allows at most 32 entries and each exemption list at most 128, all-address prefixes are rejected and client IP headers are limited to the three named values.
  Returns the normalised saved settings; unknown applications return 404.
  Changes are audited (`protection.saved`) and reach replicas through version refresh.
- `POST /api/protection-settings/batch`: one simulated, all-or-nothing settings change for a list of applications.
  The body is `{site_ids, settings}`: `site_ids` lists 1–50 distinct application ids, and `settings` is an object carrying only the fields to change (the same field names as `PUT /api/protection-settings/{id}`, for example `{"trusted_proxies":["198.51.100.0/24"],"client_ip_header":"x-real-ip"}`).
  Each listed application's stored settings — or the built-in defaults when it never saved any — receive the same overlay, are validated together, and are stored in one transaction: a missing application (404 naming `site_ids[i]`), an unknown settings field (`unknown_field` naming `settings.<field>`) or a field refused for any application stores nothing for any of them.
  The response is `{saved: true, results: [{site_id, name, settings}]}` with the normalized settings saved for each application in the order given.
  One `simulate_rule_impact` receipt covers the whole change and its `applications` report lists every application it changed; each saved row is audited as `protection.saved`.
