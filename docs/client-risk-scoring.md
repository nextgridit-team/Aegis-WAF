# Client risk scoring: cross-request reputation with decay and graduated enforcement

> **Design record.** Stages 2–5 are shipped; this page records the design and measurements. Current policy settings are in [Policies](policies.md) and current boundaries in [Current limitations](limitations.md).

Status: **stages 2–5 shipped** (Observe #209, Enforce #210, operator tools
#211, measured efficacy #212). Written 2026-12-21 for issue #198 (epic #197,
stage 1). Stage 2 shipped the score accumulation, decay and the
`risk_elevated` signal; stage 3 shipped Enforce mode and the tier ladder below
(challenge through the bot-challenge flow, block with `Retry-After`, 24-hour
long block); stage 4 shipped the MCP catalogue routes, the forgive operation,
the policy-editor risk tuning section (Off and Observe; `enforce` is selected
through the policy API) and the investigation risk filter; stage 5 measured the
scoring scenarios and posted the numbers to the Scorecard (#108). The design
below is the record of what was decided and shipped.

Aegis judges every request on its own. CRS anomaly scoring adds up evidence
*within* one request, the flood budgets judge one instant, and then the request
is forgotten. A client that sends hundreds of probes each just under the
blocking threshold, or that walks a list of scanner paths, is never treated
differently from a first-time visitor. At design time `limitations.md` recorded the gap:
"There is no reputation score, decay or reputation-driven enforcement yet."
This document designed that layer; the current limitations page now records it as shipped. It follows the precedent of the
[rule-feed retirement design](rule-feed-retirement.md): every open choice is
presented as options with a labeled recommendation, and §12 records which
choices the swarm made under its delegation and which stay with the owner.

**Product-scope test applied throughout** (RULES.md, owner 2026-12-21): risk
scoring answers "what is Aegis doing to an application's traffic now, and what
should it do next" — a gateway enforcement layer over data Aegis already
produces. Long-retention analytics, cross-application correlation, threat-intel
enrichment and case management are cut: scores TTL out with the counters, the
identity key is site-scoped, there is no reputation import/export feed, and the
SIEM gets the same access-row signals it gets today. Aegis exports to those
systems; it does not rebuild them.

## What the system already does (the design is grounded in these)

- **Trusted client identity.** `protectionPolicy.resolveClientIP`
  (`internal/app/protection.go:168`) resolves the client IP from the transport
  peer, walking `X-Forwarded-For` from the peer **towards the client only
  through trusted proxies**, or reading a configured single-value
  `ClientIPHeader`; more than 32 chain entries or an unparseable value returns
  the peer and `reliableIdentity=false`. CIDR exemptions, network access and
  flood enforcement all key on this resolution and skip unreliable identities.
  A raw forwarded header is never accepted by itself.
- **Client fingerprinting, phase 1** (`internal/app/fingerprint.go`,
  `ja4.go`): an opt-in per-application setting that captures the TLS
  ClientHello below the TLS server, computes JA4, and stores only a
  site-scoped install-key HMAC (`aegis-fingerprint-v1:<site>:<ja4>`,
  `fingerprintMAC`). The flood budgets already use it as an additional
  identity dimension (`fp:` rate key, `protection.go:304`), so one client
  stack consumes one bucket regardless of source IP. Raw JA4 is never
  persisted.
- **Bounded, explainable per-request bot suspicion** (`internal/app/bot.go`
  `botScore`): deterministic heuristics — declared scanner User-Agent 80,
  headless browser 60, empty UA 60 (opt-in), browser-header mismatch 25,
  sensitive-path probe 35 (`/.git/`, `/.env`, `/wp-config.php`,
  `/vendor/phpunit/`, scored against the normalized path spelling), frequency
  40 — against a threshold (default 60). Decisions and reasons are recorded on
  access rows.
- **Bot challenges** (`internal/app/bot_challenge.go`): self-hosted image/audio
  CAPTCHA, 5-minute expiry, five answer attempts, issuance capped at ten per
  client/application per minute, challenge state globally bounded to 10,000
  rows; a solve grants a 30-minute (1–120 configurable) clearance bound to
  application, policy revision, resolved IP and User-Agent. Challenge and
  clearance state is PostgreSQL; the bot *frequency* counters share the
  rate-state backend.
- **Flood budgets and shared rate state** (`internal/app/rate_state.go`,
  `protection.go` `protectResolved`): per-client, per-application, endpoint
  override and fingerprint budgets over one `rateState` — local memory (bounded
  map, 100,000 identities, admit-and-signal on overflow) or Redis/Dragonfly
  (namespaced keys `aegis:{ns}:rates:<hmac>`, one atomic Lua operation using
  backend server time, a registry bounding live buckets at 100,000, TTL =
  refill time plus 60 s). An enforcing control returns **503** when its shared
  counter cannot be evaluated; there is no silent fallback to local counters;
  Observe records `rate_state_unavailable` and continues.
- **Per-request detection.** Managed signatures (CRS) run anomaly scoring:
  every matched rule is collected (`managedSignatureResult.RuleIDs`), CRS's
  `blocking_inbound_anomaly_score` is evaluated against the policy threshold,
  and the prose/GraphQL confirmation layer reads the matched rules to waive
  weight. Matches **below** the blocking threshold are already recorded per
  request — they are the raw material this design accumulates.
- **Access rows and investigation.** Every request produces an access event
  with resolved peer, path class, method, status, duration, policy id/revision,
  a signals list (`client_rate`, `flood_capacity_exceeded`, `bot_would_block`,
  `managed_signature`, …), bot decision, matched rule ids and the hashed
  fingerprint. The investigation view filters these strictly with a stable
  cursor; exports are capped at 10,000 rows.
- **AI-operator surface.** MCP exposes `list_management_operations` /
  `management_read` / `management_operation` over an explicit route catalogue
  with per-route scopes (`agentScopeFor`: traffic-data reads at `evidence`,
  policy writes at `enforce`), simulation receipts for mutations, and the
  management contract (byte-identical docs twins). New routes must be added to
  the catalogue and both contract files or the parity test fails.

## Part 1 — Identity

### 1.1 The scoring identity

The score identity is the **most specific verified dimension present on the
request**, per application:

1. the site-scoped fingerprint HMAC, when the application opted into client
   fingerprinting and the connection produced one;
2. otherwise the resolved trusted client IP, but only when
   `reliableIdentity` is true — a request whose identity the trusted-proxy
   configuration cannot resolve is **never scored at all** (framing/poisoning
   from the epic: an untrusted hop must not be able to raise anyone's score).

A second, coarse record is maintained per (application, client IP) even when
fingerprinting is enabled: it observes stack-rotating clients (an attacker
minting a fresh TLS stack per connection resets the fingerprint record but
still feeds the IP record) and it is what enforces when fingerprinting is off
(the default). **Tier evaluation for a request uses the fingerprint record
when the request carries a fingerprint, and the IP record otherwise** — a
benign user behind a NAT/CGNAT/VPN egress shared with an attacker is evaluated
on their own fingerprint record, never on the shared IP record. This is the
same identity shape the flood budgets already use (`fp:` budget alongside the
IP budget, `protection.go:292-306`), applied to evaluation as well as
accounting.

**Options — session cookie (the epic's optional third dimension):**

- A. Not in the first enforcement stages; ship as a documented per-application
  option only if Observe-mode data shows shared-IP collateral that
  fingerprinting does not solve. **(Recommended.)**
- B. Ship a configured-cookie-name dimension in stage 2 alongside IP and
  fingerprint.
- C. Session cookie replaces the IP dimension entirely. (Rejected: the IP
  record is the only dimension that survives stack rotation, and the cookie is
  the only dimension a client can mint freely.)

Recommendation A, under principle 3 (reversible and small): the cookie
dimension is one more HMAC-keyed record with its own poisoning surface
(rotation is free, so its tier weights must stay bounded), and the epic
already treats it as optional. If it ships later, it follows the fingerprint
conventions exactly: configured name, install-key HMAC scoped to the site,
raw value never persisted, disabled stops new records immediately.

### 1.2 NAT, carrier-grade NAT and VPN egress

The epic's checklist, mapped to mechanisms:

- **Use the fingerprint where available** — §1.1: fingerprint-record
  evaluation, IP record kept coarse and observational when both exist.
- **Challenge before refusing** — the tier ladder (§3) challenges at a lower
  threshold than it blocks, and a solve grants the existing bot clearance,
  which suppresses re-challenge for its lifetime.
- **Keep blocks temporary** — every automatic block is a TTL'd record with
  escalating-but-bounded duration; nothing permanent without an operator or
  the AI operator (§3).
- **Decay forgets** — the half-life (§2) means a shared IP's coarse record
  falls back below enforcement once the hostile client stops.
- **Operators can forgive** — `POST /api/client-risk/{id}/forgive` (§6) zeroes
  one record and clears its block, audited.

What is deliberately NOT built: CGNAT/shared-IP detection, egress-reputation
lookups, or any cross-application view of an identity (threat-intel-shaped,
and the site-scoped HMAC makes cross-application correlation impossible by
construction).

## Part 2 — Signals and weights

Every signal is emitted by a component that already computes it. Nothing new
inspects traffic; risk scoring only accumulates what per-request decisions
already record.

| Signal | Default weight | Emitting component (existing) |
| --- | ---: | --- |
| Managed-signature rule hit (per matched rule id, **including below-threshold matches**) | 2 | managed inspection, `managedSignatureResult.RuleIDs` |
| Scanner-path request | 1 | the bot sensitive-path probe list and its normalized-path scoring (`bot.go`, `matchPath`) |
| Upstream 4xx response (400, 401, 403, 404, 405, 410; excluding 429, which the rate signal already carries; WAF-answered requests excluded — their evidence is the rule-hit signal) | 1 | access event status + `responseSource` |
| Failed bot challenge (a challenge that expired unused or exhausted its five attempts) | 8 | `bot_challenges` outcome, `botDecision.Decision` |
| Deception trap hit (a matched decoy route from the policy's [deception](policies.md#stacking-and-composition) traps; the answer is a decoy, not a block) | 8 | `evaluateTrapPolicy`, answered before managed inspection |
| Hidden-link visit (a request for the installation's hidden-link trap path while the policy enables hidden link injection; the answer is the policy's decoy, not a block) | 8 (`trap_path`) | `evaluateTrapPolicy`, answered before managed inspection |
| Robots.txt-disallowed path (`robots_ignored`: a request for a path the application's own robots.txt declares `Disallow`, when the policy opts into honoring it; the answer is the same decoy, not a block) | 4 | the robots.txt merge inside `evaluateTrapPolicy`, answered before managed inspection |
| Honeypot form field submission (`honeypot_field`: a POST form submission carrying the installation's injected hidden field with a non-empty value; the field is removed before forwarding when the body is rewritten, and a body that passes through unchanged still records the signal when it visibly carries the filled field; the signal never blocks alone) | 8 | the honeypot submission check before managed inspection |
| Rate-limit denial (`client_rate`, `endpoint_rate`, `fingerprint_rate`; the per-application `application_rate` signal does **not** score — it is not client-attributable) | 1 | flood budget decisions in `protectResolved` |
| Harvested canary-credential trip (a request carrying a canary credential the policy minted as decoy content; the strongest signal — the value exists nowhere but the planted content) | 100 | `canaryMatches` on the compiled binding, `canary_trip:<id>` access-row signals |

Defaults follow the bot-suspicion table's calibration logic (strong verified
signals high, weak spoofable signals low) and the epic's compounding-FP risk:
the weak per-request signals (scanner paths, 4xx, rate denials) sit at weight
1 so that ordinary noise — a user clicking a dead link, a misconfigured client
— cannot reach a tier alone in any realistic window; the strong signals
(challenge failure, rule hits, deception trap hits) carry the escalation. The
`robots_ignored` default of 4 sits deliberately between the weak 1-point
signals and a hand-picked trap's 8: ignoring the site's own declaration is
more deliberate than a generic scanner path, weaker than a planted decoy
route. A
blocked SQLi attempt
contributes like a below-threshold one: the block already handled that
request; the score records that the client did it.

Weights are fields on the policy spec (where bot settings, flood budgets and
managed-signature options already live), so they are **tunable per
application** through policy assignment, validated at save (0 disables a
signal; bounds 0–100). Zero is the only way a signal stops being recorded —
there is no separate "record but do not score" switch (one mechanism, no
shadow configuration).

**Decided from #197 (weak signals scoring instead of blocking): declined —
see §8.**

## Part 3 — Decay

Exponential decay with a half-life, applied lazily:

```
decayed_score = score * 0.5 ^ (elapsed / half_life)
```

- The stored `score` and its `updated_at` timestamp decay **at read time**
  inside the same atomic operation that adds new contributions — no background
  job, exactly like the token bucket's lazy refill (principle 4 precedent; the
  Redis path uses backend server time like `sharedBucketScript` does, so
  replica clock skew cannot disagree about decay).
- **Default half-life: 30 minutes**, tunable per application from 5 minutes to
  24 hours. Reasoning: a scanning session runs for minutes and must
  accumulate; a benign user's odd request should be forgotten within the
  hour; a multi-hour half-life would let a one-off trigger from yesterday
  pre-load today's enforcement. 30 minutes reaches the challenge tier only
  under sustained recent hostility.
- Record TTL = 10 half-lives (default 5 hours, bounded 1–72 h): a score
  decayed to 1/1024 of any threshold is noise, and expiring empty records is
  what bounds memory.

Options considered: a fixed sliding window (forgets too abruptly, no partial
credit for recency) and linear decay (more math on the hot path for no
behavioral benefit). Rejected.

## Part 4 — Tiers and actions

Tier thresholds apply to the decayed score of the record §1.1 evaluates:

| Tier | Default threshold | Action | Default duration |
| --- | ---: | --- | --- |
| Log | 10 | record `risk_elevated` on the access row; no traffic effect | — |
| Challenge | 25 | route the request through the existing bot-challenge flow (browser) or the documented JSON refusal (machine endpoint); a solve grants the standard clearance | clearance lifetime (30 min default) |
| Temporary block | 50 | 429 with `Retry-After` = remaining block, following the flood-denial precedent (temporary, retry-later semantics; per-request security decisions keep 403) | 10 minutes, doubling per subsequent block within the decay window |
| Long block | 100 | same 429 path | 24 hours |
| Permanent | — | **never automatic**; an operator or the AI operator applies it through the existing address-object/CIDR mechanisms, which audit and are reviewable | — |

- Escalation resets when the record decays below the tier; the ladder restarts
  at 10 minutes after the score has been under the block threshold for one
  half-life.
- The challenge tier reuses `requireBotChallenge` and its caps verbatim (one
  challenge per request regardless of which mechanism triggered it). When bot
  challenges are disabled for the application, the challenge tier degrades to
  the log tier — it never degrades to blocking.
- The block decision is part of the request's verdict, ordered after CIDR/Geo
  (network access still wins) and after per-request rules/managed signatures
  (clear attacks still block per-request, unchanged — the score is an
  additional layer, never a replacement).
- That ordering scopes when enforce mode scores a request, not whether a
  refused request is counted: when the request-time tier evaluation does not
  run because an earlier stage refused the request, the deferred update after
  the response still applies its request-time contributions — managed-signature
  rule hits, scanner paths, rate denials, deception-trap/robots/honeypot signals and
  canary trips — once per request, and the original refusal is unchanged. The
  score only affects later requests: repeated refused attacks build the record
  to the block tier, and the next ordinary request from that client receives
  429 with `Retry-After`. Observe and enforce therefore give the same score for
  the same traffic. Requests refused by a country or address-list block or by
  the temporary-block overlay contribute nothing in either mode, so a standing
  block never feeds itself. The challenge-failure signal carries across modes:
  it is attributed once per challenge id on the response path (a reissue of a
  challenge that expired unused or exhausted its attempts, or the exhausting
  verify itself), so a bot that ignores challenges escalates at the same rate
  in both modes.
- The atomic update adds this request's contributions **before** comparing
  thresholds: a request that itself crosses a boundary is acted on, not the
  next one. Tier comparisons allow a small tolerance (1e-3 points) for the
  decay accumulated across a burst's inter-request intervals, so the
  boundary-crossing request is still acted on; the tolerance sits three
  orders below the smallest gap between earned levels (one integer point),
  so it can never fire early.

**Options — block status code:** 429 + `Retry-After` (recommended; matches the
flood-denial precedent and honestly signals temporariness) vs 403 + block
page (matches per-request WAF blocks but implies a content verdict). Decided:
429.

## Part 5 — Storage

The score lives in **the same shared backend as the rate budgets**
(`rateStateSettings`: local memory, or Redis/Dragonfly) — never PostgreSQL, so
no request-path database write exists to fail. Consistency across replicas and
fail-closed semantics are inherited from that layer:

- **Key layout (Redis):** `aegis:{ns}:risk:<hmac(site:kind:identity)>`, one
  hash per record — `score`, `updated_at`, per-signal counters, `first_seen`,
  `block_until`, `block_escalation`, and a bounded display hint (§6). The key
  is the install-key HMAC (`aegis-risk-v1:` purpose prefix, site-scoped like
  `fingerprintMAC`); the hash value carries the resolved client IP for
  operator actionability — the same operational metadata access rows already
  keep, with hours-not-days retention. A separate registry ZSET bounds live
  risk records at **100,000 per namespace** (the `sharedBucketScript`
  registry pattern, same capacity discipline); record TTL as §3.
- **Key layout (memory):** a mutex-guarded map in the `floodLimiter` shape,
  capped at 100,000 identities, idle-evicted after TTL. On overflow, new
  identities are admitted **unscored** and the request is tagged
  `risk_capacity_exceeded` — the flood layer's admit-and-signal precedent
  (rejecting every new client during an IP-spray is worse than letting one
  unscored request pass, and the signal keeps the spray visible).
- **Cost per request:** in memory mode, one map operation inside the existing
  limiter discipline. In shared mode, **one round trip**: the risk read-modify-
  write runs as a second Lua script fused into the same `EVALSHA` round trip
  as the flood take whenever both apply (flood protection off + risk on is the
  only case that pays a standalone trip). It shares the work channel, pool
  bounds, 100 ms default timeout (20–250 configurable) and failure cooldown.
  The upstream-4xx contribution is applied by a deferred asynchronous update
  after the response completes (the access-logging precedent: forwarding
  beats durability; under pressure the deferred write is dropped and
  signalled, never allowed to block the response path). Stage 2 adds a
  benchmarks.md table for the measured cost; the budget is the rate-state
  timeout envelope.
- **Fail-closed:** exactly the rate-state semantics. Observe mode records
  `risk_state_unavailable` and continues. Enforce mode returns **503** when the
  risk state cannot be evaluated on a request whose tier evaluation would
  apply an action — no silent fallback to local scoring, no silent skip of the
  enforcement layer. Backend restart/eviction can reset scores, as it can
  reset budgets; documented, not worked around.

## Part 6 — Evidence

Every score-driven decision is explainable from what the record already
holds. The evidence shape (also the `explain` API response):

```json
{
  "id": "b64recordid",
  "identity_kind": "ip",
  "client_ip": "203.0.113.7",
  "score": 14,
  "half_life_s": 1800,
  "tier": "log",
  "contributions": {
    "managed_rule_hits": {"count": 3, "points": 6},
    "scanner_paths": {"count": 6, "points": 6},
    "upstream_4xx": {"count": 0, "points": 0},
    "challenge_failures": {"count": 0, "points": 0},
    "rate_denials": {"count": 2, "points": 2},
    "trap_paths": {"count": 0, "points": 0},
    "robots_ignored": {"count": 0, "points": 0},
    "honeypot_fields": {"count": 0, "points": 0},
    "canary_trips": {"count": 1, "points": 100},
    "session_behaviour": {"count": 0, "points": 0},
    "endpoint_sequences": {"count": 0, "points": 0},
    "bot_reputation": {"count": 0, "points": 0}
  },
  "first_seen": "2026-12-21T10:04:00Z",
  "last_seen": "2026-12-21T10:19:00Z",
  "expires_at": "2026-12-21T15:19:00Z",
  "blocked_until": null
}
```

- **Access rows:** tier actions append signals (`risk_elevated`,
  `risk_challenge`, `risk_block`, `risk_long_block`, plus
  `risk_state_unavailable` and `risk_capacity_exceeded`), and the request detail view gains a risk block
  (decayed score, tier, the contribution summary) beside the bot decision —
  the same place operators already read suspicion reasons and challenge
  outcomes. The matched-rule detail stays the per-request story; the risk
  block is the cross-request story.
- **Investigation history:** the existing strict filters gain
  `min_risk_tier` alongside the existing client IP/CIDR filter, on the same
  cursor and export paths — an operator answers "what did the gateway do with
  this client" from the same view they use today. No new case or timeline
  store (out of scope); the SIEM export carries the new signals unchanged.
- **What is deliberately not recorded:** request content. Contributions are
  counts per signal class, plus the matched rule ids the access row already
  carries. The explain string a human reads is
  `14 points: 3 SQLi-rule hits, 6 scanner-path requests, 2 rate denials` —
  classes and counts, never payload text (the matched-target-name convention).

## Part 7 — Management API and MCP

Concrete shapes. All routes are administrator-session (CSRF) as usual; MCP
reaches them through the route catalogue with the scopes below, and the docs
contract's area files under `docs/management-api/` gain the
same sections.

**List highest-scoring clients:**

```
GET /api/client-risk?site_id=1&limit=50&cursor=...
200 {"clients":[ <evidence objects as §6, ordered by score desc> ],
     "next_cursor":"..."}
```

**Explain one client:** `GET /api/client-risk/{id}` → the §6 object (404 for a
foreign or expired id — no existence oracle).

**Forgive/reset one client:**

```
POST /api/client-risk/{id}/forgive
200 {"forgiven":true,"prior_score":14,"prior_tier":"log"}
```

Zeroes the record and clears any block in one operation, audited as
`risk.client_forgiven` (actor, record id, prior score/tier). Forgiving is not
exemption: the client starts from zero and can re-accumulate.

**Tune weights and tiers per application:** the policy spec gains a
`client_risk` object — `mode` (`off`/`observe`/`enforce`), `weights` (the nine
single-request signals), `half_life_s`, `thresholds` (`log`, `challenge`, `block`,
`long_block`), `block_minutes`, `escalation_factor` — edited through the
existing `PUT /api/policies/{id}` (validated, revisioned, audited like every
policy field; no new value mutation route). Three further contribution
classes come from the bot intelligence stage 2 signals (#366, see
[bot protection](bot-protection.md#session-behaviour-endpoint-sequences-and-bot-reputation)):
`session_behaviour` (2 points per signal), `endpoint_sequences` (4) and
`bot_reputation` (8). Their weights are fixed and are not part of
`client_risk.weights`; the operator control per signal is the policy's
`bot_intelligence` mode. Example write fragment:

```json
{"spec":{"client_risk":{"mode":"observe","weights":{"managed_rule_hit":2,
 "scanner_path":1,"upstream_4xx":1,"challenge_failure":8,"rate_denial":1,
 "trap_path":8,"canary_trip":100,"robots_ignored":4,"honeypot_field":8},
 "half_life_s":1800,"thresholds":{"log":10,"challenge":25,"block":50,
 "long_block":100},"block_minutes":10,"escalation_factor":2}}}
```

A policy saved earlier with only the five original weight keys could store
`trap_path` and `canary_trip` at 0. A stored weights object without
`robots_ignored` defaults that weight to 4 at compile and one without
`honeypot_field` defaults it to 8 instead of disabling the signal, while an
explicit 0 stays off. The Policies page flags such a policy and
offers **Restore defaults** (the normal policy save with 8 and 100) or **Keep
them off** (a remembered per-policy choice recorded by
`POST /api/policies/{id}/client-risk-zero-weights/keep-off` without changing
the spec or revision); nothing changes on upgrade or load. The policy list
carries `client_risk_zero_weights_notice` for the notice.

**MCP scopes (`agentScopeFor`):** `GET /api/client-risk` and
`GET /api/client-risk/{id}` → `evidence` (traffic-data reads, like
access-logs); `POST /api/client-risk/{id}/forgive` → `enforce` (it changes
live traffic handling immediately); weight/tier tuning rides the existing
policy PUT at `enforce`. The catalogue, parity test and contract twins are
updated in the same change as each route (stage 4).

## Part 8 — Per-application options, and the #197 decision

Per-application = per policy, like every other protection tuning. Defaults are
chosen so that **nothing changes for any existing application** until an
operator turns the feature on: `client_risk` is absent from existing policy
specs, absence means off, and stage 2 ships Observe-only anyway.

**The #197 decision — may weak single-request signals contribute to the score
instead of blocking outright?** (e.g. a below-threshold managed
signature allowed through, with its weight added to the client's score, so a
careful attacker's first probe passes but the tenth does not). Options:

- A. Keep the default exactly as today: per-request blocking unchanged; the
  score only adds on top. **(Recommended as default; the epic's stated
  default.)**
- B. A per-application opt-in flag (default off) under which configured weak
  signals — never strong ones, never CIDR/Geo or method enforcement — are
  downgraded from block to allow-plus-score for clients below the challenge
  tier.
- C. Make B the global default. (Rejected outright: it changes what
  "protected" means for every deployment.)

**Decided by the owner (2027-01-01): declined — option A stands.** B was the
swarm's recommendation, but the choice was the owner's, not delegated: it
trades a first-probe pass for reduced false positives on benign text, a
protection-semantics call the delegation principles do not cover (principle 1
argues against any default weakening; principle 4 has no precedent). The
owner declined it: with the option on, some requests that are blocked today
would pass until a client has collected enough points, and on the shared-IP
benign replay legitimate traffic reaches the long-block tier when
fingerprinting is off, so the option would weaken detection on one side and
could lock out real users on the other. Nobody has asked for it so far. This
can change: a user who needs it can open a new issue with the case and its
measurement. Per-request blocking stays the only behaviour and the option is
not built.

## Part 9 — Privacy

- **Short retention by construction:** score records live only in the
  rate-state backend and TTL out (default 5 hours, bounded 72). No PostgreSQL
  table of scores exists. Access rows carry the tier signals within the
  existing traffic-log retention (24-hour default window); the only durable
  records are the audited operator actions (`risk.client_forgiven`).
- **Keyed hashing consistent with fingerprint storage:** the record key is a
  purpose-separated (`aegis-risk-v1:`), site-scoped install-key HMAC — the
  same construction and rationale as `fingerprintMAC`, so risk keys cannot be
  correlated across applications or reversed without the key. The resolved
  client IP inside the record value is the same operational metadata access
  rows already carry, with shorter retention; the display hint exists so the
  list is actionable, and §7's routes are administrator-scoped like the
  access-log routes that show IPs today.
- **Privacy-guide changes** (`evidence-privacy.md`, stage 2): a
  client-risk paragraph — risk scores are derived from access metadata
  (resolved IP, matched rule ids, response status), keyed-hashed per
  application, retained only for the TTL, never exported as a corpus; the
  explain API is the only reconstruction and it lives inside the same
  administrator boundary as request investigation. Hashing is
  pseudonymization, not anonymization, as everywhere else in Aegis.

## Part 10 — Measurement plan

Two efficacy-harness scenarios (issue #145's harness discipline; results are
posted to the Scorecard #108 as comments, the measuring lane never edits the
table):

1. **Multi-request scanner.** A new harness phase (the existing phases are
   single-request batteries; this one scripts a sequence): one client sends
   the below-threshold probe corpus — borderline payloads the before-run
   lists as unblocked plus the scanner-path list — at request cadence.
   Acceptance: the client's record reaches the challenge tier within a
   bounded number of requests (per the default weights; the bound is part of
   the stage 2 report), the temporary-block tier under sustained probing,
   and decays back below the log tier within two half-lives of stopping.
   Control: the same run with the feature off (same head, harness toggle)
   shows every request still forwarded — proving the tier actions are the
   score's, not a rules change.
2. **Shared-IP benign population.** The legit corpus plus the held-out benign
   sets replayed from one source IP with fingerprinting off (worst case: one
   coarse IP record), and separately with fingerprinting on (each corpus
   client a distinct fingerprint). Acceptance: zero benign identities reach
   the challenge tier; zero per-case new false positives under the zero-FP-
   rise rule (same case ids, same rule ids, base-ruleset only). With
   fingerprinting on, the bad-actor scenario from (1) running concurrently
   must not raise any benign fingerprint's tier — the NAT separation proof.

Both scenarios run on the merged tree at the stage 2 head, before/after and
control, per the attribution discipline already in the harness.

## Part 11 — Staging (filed as issues after this design merges)

- **Stage 2 — scoring in Observe mode** (compute, store, expose, explain; no
  enforcement). Acceptance: scores computed per request within the §5 cost
  budget (benchmarks.md table added); `GET /api/client-risk` list/explain live
  with docs twins; access rows carry `risk_elevated` only; Observe-only (no
  tier action exists yet); full gate + efficacy Observe numbers posted.
- **Stage 3 — enforcement tiers** (challenge, temporary block with
  escalation, long block). Acceptance: red-first tests pin each tier action,
  the 503 fail-closed path in enforce mode, and the NAT separation
  (fingerprint-record evaluation); challenge tier reuses the bot-challenge
  caps; escalation reset proven; scenario 1 green. Shipped: the ladder
  runs on the request path with the contributions added before the
  threshold comparison, in both state backends (the shared backend's Lua
  script runs the same ladder server-side); the challenge tier degrades to
  the log tier's signal-only behavior when challenges are off or the
  endpoint is a machine endpoint, and never blocks. One honest correction
  to §1.1's decay claim: a score that peaked exactly at the block
  threshold (50) decays to 12.5 after two half-lives — still above the log
  threshold — and below it inside three; the scenario-1 harness phase
  asserts both half-life bounds, and any peak under 40 does cross log
  within two.
- **Stage 4 — AI-operator tools and dashboard view.** Acceptance: MCP
  catalogue/parity/contract twins for the three routes with scopes; forgive
  audited; policy-editor fields for `client_risk` with the editor UI suite
  extended; dashboard risk column/filter.
- **Stage 5 — efficacy measurement and Scorecard.** Acceptance: both §10
  scenarios recorded with controls; zero benign-FP rise per-case; numbers
  posted to #108; the #197 decision (§8) re-presented to the owner with the
  measured trade-off if they have not decided earlier.

Out of scope for all stages: any SIEM/case/timeline feature, cross-application
identity correlation, reputation import/export, and permanent automatic
blocks.

## Part 12 — Decisions

**Decided by the swarm under its delegation** (owner direction 2026-12-21;
the four principles are 1 secure by default, 2 least surprise, 3 reversible
and small, 4 follow precedent):

- Identity model — most-specific verified dimension, IP record kept coarse;
  unreliable identities never scored (principles 1 and 4 — the flood budgets'
  identity shape).
- Session cookie deferred beyond stage 2 (principle 3), fingerprint
  conventions if it ships.
- Signal set and default weights — weak spoofable signals at 1, challenge
  failure 8, rule hits 2, robots.txt-disallowed paths 4 (between weak signals
  and a hand-picked trap), honeypot form field submissions 8 (comparable to a
  deception trap hit); per-policy tunability (principles 1 and 4 — the
  bot-suspicion table's calibration logic).
- Lazy exponential decay, 30-minute default half-life, 10-half-life TTL
  (principles 3 and 4 — the token bucket's lazy refill).
- Tier ladder, thresholds and durations; 429 + `Retry-After` for blocks;
  challenge tier degrades to log, never block, when challenges are off
  (principles 1, 2 and 4 — the flood-denial and bot-challenge precedents).
- Storage in the rate-state backend, key layout, 100k bounds,
  admit-and-signal on memory overflow, fail-closed 503 in enforce mode
  (principles 3 and 4 — no new service, no second state model).
- Evidence as counts per signal class on access rows + explain API; no new
  durable store (principles 3 and 4 — matched-target-name convention).
- MCP scopes: evidence/evidence/enforce (principle 4 — `agentScopeFor`
  precedent).
- Observe-first rollout, feature off by default, no default change for
  existing applications (principles 1 and 2).

**Left for the owner:**

- The #197 decision (§8): weak signals contributing to the score
  instead of blocking — declined by the owner on 2027-01-01; per-request
  blocking stays the only behaviour and the option is not built.
- Whether, after stage 5's measurements, `client_risk` should default to
  Observe for new policies (a default-posture change; principles 1 and 2
  permit deciding it, but the owner asked for this epic personally and its
  enforcement posture is theirs to set).

## Facts verified for this document

- `resolveClientIP` trusted-proxy walk-back and `reliableIdentity`:
  `internal/app/protection.go:168-203`.
- Fingerprint HMAC and `fp:` rate budget: `internal/app/fingerprint.go:161-191`,
  `internal/app/protection.go:292-306`.
- Bot suspicion table, sensitive-path list and normalized-path scoring:
  `internal/app/bot.go:60-104`; challenge issuance caps, attempts and
  clearance bounds: `internal/app/bot_challenge.go:142-178`,
  `docs/bot-protection.md`.
- Rate-state backends, key namespace, registry cap, TTL and fail-closed
  behavior: `internal/app/rate_state.go:212-284`,
  `docs/shared-rate-state.md`.
- Below-threshold managed-signature matches recorded per request:
  `internal/app/managed_inspection.go` (`collectManagedMatches`), anomaly
  threshold evaluation and matched-rule reading in
  `internal/app/prose_confirmation.go:102-160` (`proseDecision`).
- Access-event fields and signals: `internal/app/app.go:80` (`accessEvent`),
  `internal/app/app.go:615-780` (signals list, event construction).
- Investigation filters, cursor and export cap: `internal/app/investigation.go:16-60`,
  `docs/request-investigation.md`.
- MCP catalogue, scopes and the contract's area files: `internal/app/mcp_operations.go:27-72`,
  `docs/management-api/`.
- Efficacy harness phases and held-out set conventions: `tests/efficacy.py`.
- Technology-scoped guard precedent (#157) and the #145 accuracy program's
  false-positive discipline inform §8 and §10.
- No container build, deployment or network access was used to produce this
  document; every mechanism cited is in the repository at `origin/main`
  `51ac5f6`.
