## Shared counter settings

Shared counter configuration: `GET/PUT /rate-state`, `POST /rate-state/test`.
Fields are `backend` (memory/redis), `address` (host:port), optional `username`/write-only `password`, `clear_password`, `tls`, `timeout_ms` (20–250, default 100), and current `revision`.
Reads return nested `settings`, `has_password`, loaded revision and failure count.
Configuration scope covers MCP; PUT requires simulation.
See [optional Redis/Dragonfly counters](../shared-rate-state.md).

## Client risk scoring

Stage 2 of [client risk scoring](../client-risk-scoring.md) ships Observe mode only.
A policy spec gains `client_risk` with `mode` (`off`, absent-by-default, `observe`, or `enforce`) and `weights` (`managed_rule_hit`, `scanner_path`, `upstream_4xx`, `challenge_failure`, `rate_denial`, `trap_path`, `canary_trip`, `robots_ignored`, `honeypot_field`; 0–100 points each, defaults 2/1/1/8/1/8/100/4/8).
An omitted `robots_ignored` on a stored weights object defaults to 4 and an omitted `honeypot_field` defaults to 8, while an explicit 0 disables the signal.
The block also carries `half_life_s` (300–86400, default 1800), `thresholds` (`log`, `challenge`, `block`, `long_block`; 1–100000 each, non-decreasing, defaults 10/25/50/100), `block_minutes` (1–1440, default 10) and `escalation_factor` (1–10, default 2).
Absence means off and nothing changes for existing policies; Observe mode never alters a response.
Enforce mode (stage 3, #210) acts on the tier ladder: the request's contributions are added before the thresholds are compared, so the boundary-crossing request is acted on, not the next one.
A score at the `challenge` tier routes the request through the existing bot-challenge flow — the same caps, the same clearance grant, one challenge per request regardless of the mechanism — and degrades to the log tier's behavior (the signal only) when challenges are off or the endpoint is a machine endpoint; it never blocks.
A score at the `block` tier answers `429` with a `Retry-After` of the block's remaining seconds (`block_minutes`, doubling per subsequent block inside the decay window; the ladder restarts at the base duration after the score has stayed under the block threshold for one half-life), and a standing block holds for its duration.
The `long_block` tier is a flat 24-hour block.
Permanent blocks are never automatic.
The decision is ordered after network access and the per-request rules, so a clear attack still blocks per-request and network access still wins; the evaluated record is the fingerprint's when the request carried one (a shared egress cannot raise other fingerprints' tiers), the resolved IP's otherwise.
Enforce mode fails closed with `503` when the risk state cannot be evaluated, mirroring the bot layer's state-unavailable precedent; the response-time upstream-4xx contribution still lands after the response completes and affects the next request's evaluation.
Scores ride the shared rate-state backend (memory or Redis/Dragonfly) with lazy exponential decay by half-life; records key on a site-scoped `aegis-risk-v1` install-key HMAC of the resolved client IP or browser fingerprint (the fingerprintMAC construction, so keys cannot be correlated across applications) and TTL out after ten half-lives bounded 1–72 hours.
Each request's nine single-request signal classes — managed-signature rule hits, scanner-path requests (the bot layer's sensitive-path list), upstream 4xx responses, challenge failures, flood denials, deception trap hits (the [deception](../policies.md#stacking-and-composition) option's matched decoy routes), robots.txt-disallowed paths (`robots_ignored`, default weight 4), honeypot form field submissions (`honeypot_field`, default weight 8) and canary trips (a request carrying a minted canary credential) — contribute their weight.
The upstream-4xx contribution is applied after the response completes, and a shared-backend error records the `risk_state_unavailable` signal on the access row without failing the request.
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
The client-risk routes are workspace-wide: an agent key with an `application_scope` and an application-scoped administrator are refused on them, and a key with `tighten_only` may not call the forgive mutation.
Forgiveness needs no `simulate_rule_impact` receipt: it is not a gated protection route, is called directly through `management_operation`, and `simulate_rule_impact` refuses it as an operation that needs no receipt; it cannot be staged with `propose_change` either.
With the memory rate-state backend each replica keeps its own risk records; Redis/Dragonfly shares them.

`GET /api/field-learning?site_id=1` lists one application's observed field shapes (#326, stage 1): per endpoint (method and normalized path class) and field (source `query` or `body`, plus the name), the sample count, the distinct-client count (a keyed hash, never an address; the counter saturates at 128 distinct clients), the observed length range and per-shape counts (`numeric`, `identifier`, `prose`, `markup`, `search`, `mixed`).
The summaries hold shapes and counts only — never a request value — are bounded per application, endpoint and field, and expire after 24 hours without traffic.
Only requests the policy allowed and did not flag contribute (blocked, bot-flagged or flagged by a managed signature or custom rule are excluded), and learning is off by default.
The option is `field_learning` on the policy spec (or the application's protection settings): `mode` is `off` or `observe`, plus three draft thresholds with defaults — `min_samples` (1–100000, default 20), `min_clients` (2–128, default 3; one client never drafts) and `window_seconds` (60–86400, default 3600).
In a stacked scope the first observing policy's thresholds apply.
The capture runs inside the managed-signature inspection, so learning records nothing unless managed signatures are enabled for the policy; with them off the mode is accepted but stays idle.
The route is an administrator-session read.

`GET /api/field-learning/drafts?site_id=1` lists the pending draft field declarations derived from those shapes (#326, stage 2; MCP scope `read`): `{site_id, thresholds:{min_samples,min_clients,window_seconds}, drafts:[{id, declaration, confidence, evidence, warning?}]}`.
The listing resolves the option the way a request resolves its policy, in binding priority order: the first binding whose `field_learning` observes supplies the thresholds, and an unfiltered binding serves every client so the walk stops there; when only address-filtered bindings exist and none observes, the application's protection settings supply the option.
A listing has no client address, so an address-filtered observing binding is an approximation of the per-address selection a request makes.
Nothing is listed while the resolved option does not observe, even when summaries remain in the store.
A field drafts only when its samples observed inside the window (with the resolved thresholds, defaults for unset values) reach `min_samples` and its distinct clients (the cumulative count stage 1 records, saturating at 128) reach `min_clients`; `declaration` is in the [application declaration](19-application-declarations.md) format (`path_prefix`, `location`, `field_name`, `content_type`) and passes the same normalizer a save does, so an unrepresentable name, location or prefix produces no draft.
The dominant shape (ties resolved in the order the shapes are named above) picks the content type: `prose` and `markup` draft `rich-text`, `search` drafts `sql`, and `numeric`, `identifier` and `mixed` draft nothing.
A `query` field drafts location `query`, a body field `form`, and an engine-reported `json.` body path drafts location `json` with the prefix removed.
`path_prefix` is the endpoint class's static prefix before the first `{id}`, `{uuid}` or `{hash}` placeholder (`/` when the class starts with one).
`confidence` and `evidence.share` are the share of the window's samples whose shape matches the draft (three decimals), and `evidence` carries the endpoint, shape, `samples`, `matching`, `share`, `clients`, `window_seconds` and the window's per-shape `shapes` counts.
A draft whose waiver would exempt content matching an attack signature carries a `warning`: any observed `markup` sample in a `rich-text` draft's window (the HTML-tag and script families it waives), whether or not markup is the dominant shape, and observed search-expression syntax on a `sql` draft (the SQL-injection family it waives).
Each draft carries a stable `id` for the review actions below, derived from the proposed declaration, so it keeps its id while its evidence changes.
Decided drafts and drafts whose declaration is already stored on the application are left out of the pending listing; the recorded decisions remain readable below.
Listing a draft never changes inspection, stores a declaration or applies anything.

`POST /api/field-learning/drafts/accept`, `POST /api/field-learning/drafts/edit` and `POST /api/field-learning/drafts/reject` review one pending draft by its `id` (#326, stage 3; MCP scope `enforce`).
Each request names `site_id` and `draft_id`, with an optional `reason` of at most 500 plain-text characters that is stored with the decision.
`accept` takes `declaration` (the draft's proposed declaration, refused with 400 when it differs from the current draft) and `revision` (the application's declaration revision the caller reviewed; a mismatch is 409 with a reload hint).
It writes that declaration into the application's declarations, bumping the revision and auditing `application_declarations.saved`.
`edit` takes `declaration` (the edited declaration, normalized and validated by the same rules as a declaration save, and refused with 400 when it equals the draft or is invalid) and `revision`, writes the edited declaration and records both the proposed and the written declaration.
`reject` takes no declaration or revision, writes nothing to the application's declarations, and records only the rejection.
Accept and edit refuse a 33rd declaration with the existing 400 limit, and an unknown application, draft or a stopped observer returns 404.
A draft can be decided once: a second decision on the same `draft_id` returns 409, and a decided draft leaves the pending listing.
Every decision is stored per application with `draft_id`, `action` (`accepted`, `edited` or `rejected`), the `proposed` declaration, the written `declaration` for accept and edit (absent for reject), `actor`, optional `reason` and `decided_at`; `GET /api/field-learning/decisions?site_id=1` lists them newest first (MCP scope `read`).
Each decision is audited as `field_declaration.accepted`, `field_declaration.edited` or `field_declaration.rejected` with the actor and the declaration, and is attributed to the application in the change feed.
The MCP `management_operation` path follows the `PUT /api/application-declarations/{id}` safety rules: accept and edit write declarations and therefore require a `simulate_rule_impact` receipt, while reject changes no live configuration and needs none.
Nothing relaxes detection on its own: a field's rules are waived only after a declaration is accepted (or an edit is written), and the review surface is the only way learning changes an application's declarations.

`GET /api/field-learning/drift?site_id=1` reports drift after acceptance (#326, stage 4; MCP scope `read`): `{site_id, thresholds:{min_samples,min_clients,window_seconds}, drift:[{kind, declaration, evidence}]}`.
Each entry is one finding inside the application's evidence window that meets the resolved `min_samples` and `min_clients` floors, with the same `evidence` shape as a draft (`endpoint`, `shape`, `samples`, `matching`, `share`, `clients`, `window_seconds` and the per-shape counts).
`kind` is `type_mismatch` when a stored declaration covers the observed field (same location and field name under its path prefix) and the dominant shape no longer matches the declared content type: `rich-text` matches `prose` and `markup`; `markdown`, `shell` and `code` also match `mixed`; `sql` matches `prose`, `search` and `mixed`; `theme-css` matches `prose` and `mixed`; `numeric` and `identifier` shapes match no content type.
The `declaration` is the stored declaration, and the longest matching path prefix decides when several cover the field.
`kind` is `undeclared_field` when no declaration covers the observed field and the dominant shape drafts a content type (`prose` and `markup` propose `rich-text`, `search` proposes `sql`); its `declaration` is that proposed declaration, already normalized.
A field whose proposed draft already carries a review decision is not reported again, and shapes that propose no content type (`numeric`, `identifier`, `mixed`) and observations without a valid location, field name or prefix are left out.
Nothing is reported while the resolved option does not observe, even when summaries remain in the store.
The report is read-only: it never writes, relaxes or replaces a declaration, and reading it audits no change.
