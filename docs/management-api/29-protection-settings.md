## Application protection settings

- `GET /api/protection-settings`: rows of `{site_id, name, settings, default}` for every application in the caller's scope, including applications that never saved protection settings.
  `default` is `true` when no row was saved and `settings` carries the built-in defaults, so a caller can tell defaults from a saved configuration; saved rows carry `default: false`.
  Each settings object carries `mode` and `bot_mode` (`off`, `observe` or `block`), `requests_per_second`, `burst`, `site_requests_per_second`, `site_burst`, `block_empty_user_agent`, `client_fingerprinting`, `bot_challenge`, `trusted_addresses`, `flood_exempt_addresses`, `bot_exempt_addresses`, `trusted_proxies`, `client_ip_header` (`x-forwarded-for` by default, or `x-real-ip`/`cf-connecting-ip`), `flood_exempt_cidrs`, `bot_exempt_cidrs` and optional `client_risk`, `field_learning` and `bot_intelligence`.
  See [dashboard and protection](../dashboard.md), [header and CIDR controls](../headers-and-cidrs.md), [bot protection](../bot-protection.md) and [client risk scoring](../client-risk-scoring.md).
- `PUT /api/protection-settings/{id}`: complete replacement settings for one application.
  Modes must be `off`, `observe` or `block`; limits must be positive with bursts at least as large as the matching requests-per-second limit; `trusted_proxies` allows at most 32 entries and each exemption list at most 128, all-address prefixes are rejected and client IP headers are limited to the three named values.
  Returns the normalised saved settings; unknown applications return 404.
  Changes are audited (`protection.saved`) and reach replicas through version refresh.
