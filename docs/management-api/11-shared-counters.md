## Shared counter settings

Shared counter configuration: `GET/PUT /rate-state`, `POST /rate-state/test`.
Fields are `backend` (memory/redis), `address` (host:port), optional `username`/write-only `password`, `clear_password`, `tls`, `timeout_ms` (20–250, default 100), and current `revision`.
Reads return nested `settings`, `has_password`, loaded revision and failure count.
Configuration scope covers MCP; PUT requires simulation.
See [optional Redis/Dragonfly counters](../shared-rate-state.md).

## Client risk scoring

Stage 2 of [client risk scoring](../client-risk-scoring.md) ships Observe mode only.
A policy spec gains `client_risk` with `mode` (`off`, absent-by-default, `observe`, or `enforce`), `weights` (`managed_rule_hit`, `scanner_path`, `upstream_4xx`, `challenge_failure`, `rate_denial`, `trap_path`, `canary_trip`; 0–100 points each, defaults 2/1/1/8/1/8/100), `half_life_s` (300–86400, default 1800), `thresholds` (`log`, `challenge`, `block`, `long_block`; 1–100000 each, non-decreasing, defaults 10/25/50/100), `block_minutes` (1–1440, default 10) and `escalation_factor` (1–10, default 2).
Absence means off and nothing changes for existing policies; Observe mode never alters a response.
Enforce mode (stage 3, #210) acts on the tier ladder: the request's contributions are added before the thresholds are compared, so the boundary-crossing request is acted on, not the next one.
A score at the `challenge` tier routes the request through the existing bot-challenge flow — the same caps, the same clearance grant, one challenge per request regardless of the mechanism — and degrades to the log tier's behavior (the signal only) when challenges are off or the endpoint is a machine endpoint; it never blocks.
A score at the `block` tier answers `429` with a `Retry-After` of the block's remaining seconds (`block_minutes`, doubling per subsequent block inside the decay window; the ladder restarts at the base duration after the score has stayed under the block threshold for one half-life), and a standing block holds for its duration.
The `long_block` tier is a flat 24-hour block.
Permanent blocks are never automatic.
The decision is ordered after network access and the per-request rules, so a clear attack still blocks per-request and network access still wins; the evaluated record is the fingerprint's when the request carried one (a shared egress cannot raise other fingerprints' tiers), the resolved IP's otherwise.
Enforce mode fails closed with `503` when the risk state cannot be evaluated, mirroring the bot layer's state-unavailable precedent; the response-time upstream-4xx contribution still lands after the response completes and affects the next request's evaluation.
Scores ride the shared rate-state backend (memory or Redis/Dragonfly) with lazy exponential decay by half-life; records key on a site-scoped `aegis-risk-v1` install-key HMAC of the resolved client IP or browser fingerprint (the fingerprintMAC construction, so keys cannot be correlated across applications) and TTL out after ten half-lives bounded 1–72 hours.
Each request's seven single-request signal classes — managed-signature rule hits, scanner-path requests (the bot layer's sensitive-path list), upstream 4xx responses, challenge failures, flood denials, deception trap hits (the [deception](../policies.md#stacking-and-composition) option's matched decoy routes) and canary trips (a request carrying a minted canary credential) — contribute their weight; the upstream-4xx contribution is applied after the response completes, and a shared-backend error records the `risk_state_unavailable` signal on the access row without failing the request.
Three further classes come from the [bot intelligence](../bot-protection.md#session-behaviour-endpoint-sequences-and-bot-reputation) stage 2 signals when the policy's `bot_intelligence` modes enable them: `session_behaviour` (2 points per signal), `endpoint_sequences` (4) and `bot_reputation` (8), at fixed weights that are not part of `client_risk.weights`.

`GET /api/client-risk?site_id=1&limit=50&cursor=...` lists a site's highest-scoring client records, score-descending with an opaque cursor (`limit` 1–100, default 50; unknown filters are rejected).
`GET /api/client-risk/{id}` returns one evidence object; foreign or expired ids return 404, with no existence oracle.
Both are administrator-session routes and return 503 when the shared backend cannot serve them.
Evidence objects carry `id`, `identity_kind` (`ip` or `fingerprint`), `client_ip` display hint, rounded `score`, `half_life_s`, `tier` (`none`/`log`/`challenge`/`block`/`long_block`), per-signal `contributions` (`count` and `points`, never request content), `first_seen`, `last_seen`, `expires_at` and `blocked_until` (the enforcement block's end, null while unblocked).
When a request's decayed score crosses the log threshold, its access row gains the `risk_elevated` signal.
`POST /api/client-risk/{id}/forgive` zeroes one record and clears any block in a single operation — forgiving is not exemption, the client starts from zero and can re-accumulate — and returns `{"forgiven":true,"prior_score":14,"prior_tier":"log"}`; the id discipline matches explain (a foreign, expired or already-forgiven id is a 404 with no existence oracle, and nothing is audited when nothing happened).
Every forgive is audited as `risk.client_forgiven` with the actor, the record id and the prior score and tier.
The investigation listing and export gain `min_risk_tier` (`log`/`challenge`/`block`/`long_block`) alongside the existing client IP/CIDR filter, on the same cursor and export paths: a tier matches rows carrying any signal at or above it (`risk_elevated` for log, `risk_challenge` for challenge, `risk_block` for block, `risk_long_block` for long block).
MCP reaches the reads with the `evidence` scope and the forgive mutation with `enforce` — it changes live traffic handling immediately; weight and threshold tuning rides the existing policy `PUT` at `enforce`.

`GET /api/field-learning?site_id=1` lists one application's observed field shapes (#326, stage 1): per endpoint (method and normalized path class) and field (source `query` or `body`, plus the name), the sample count, the distinct-client count (a keyed hash, never an address), the observed length range and per-shape counts (`numeric`, `identifier`, `prose`, `markup`, `search`, `mixed`).
The summaries hold shapes and counts only — never a request value — are bounded per application, endpoint and field, and expire after 24 hours without traffic.
Only requests the policy allowed and did not flag contribute (blocked, bot-flagged or flagged by a managed signature or custom rule are excluded), and learning is off by default (`field_learning.mode` `off` or `observe` on the policy spec).
The capture runs inside the managed-signature inspection, so learning records nothing unless managed signatures are enabled for the policy; with them off the mode is accepted but stays idle.
The route is an administrator-session read; drafts, review and drift are the later stages of #326.

