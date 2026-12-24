This records shipped behavior rather than proposed features. Container builds use `latest` plus unique build tags/digests; these dated entries are not semantic-version releases. Starting with `v0.1.0-rc1`, tags cut signed semantic-version releases through the release workflow (cosign-keyless image and rule-feed artifacts; see [release engineering](docs/image-builds.md)).

## Unreleased — canary credentials (#245)

- **Minted decoy secrets per policy (schema 40).** A policy can carry canary credentials — `api_key`, `bearer` or `basic` shapes — minted through `POST /api/policies/{id}/canary-credentials` and planted in decoy content (a trap-path response, a decoy config file, an HTML comment) named by the free-text `placement`. Only the SHA-256 of the canonical value is stored; the plaintext appears exactly once, in the mint response. Rotation is mint-and-revoke: `DELETE /api/policies/{id}/canary-credentials/{cid}` removes the row (trip history stays readable), and a stored value is never rewritten in place. A policy holds at most 20; `expires_at` retires a canary without deleting it. Listing (`GET`) never returns the value or its hash. All three routes are in the MCP catalog (`read` for the list, `enforce` for mint and revoke).
- **Every request is watched, bounded and invisible.** The selected policy binding carries a compiled hash set (round-tripped by the snapshot cache, so the offline boot fast path matches exactly like a fresh load), and each request's candidates — the Authorization credential (bearer token, decoded basic pair, raw value), cookie values, header values and bounded form/JSON body string fields (256 KiB prefix, 512 fields, depth 8, values ≤512 bytes, ≤256 candidates) — are hashed once and looked up. A trip changes nothing the client sees: the request is answered and forwarded ordinarily, and the access row gains a `canary_trip:<id>` signal. Policies with no canaries skip the stage entirely.
- **A trip is the strongest client-risk signal.** `canary_trips` joins the contribution set with a default weight of 100 (0 disables, 0–100 bounds) — a harvested value exists nowhere but planted decoy content, so it outweighs every heuristic. The `canary_trip` alert-rule kind counts trips in its window and its details name the harvested placement(s).
- **Dashboard surfaces.** The signals panel labels canary trips, and the alert-rule kind list includes them.

## Unreleased — rule and detection PRs stop rebuilding the release artifacts (#402)

- **`build-rule-feed.py --check` gains a sources mode.** `--check --sources` validates every rule source and that the artifacts would build — reporting the release a rebuild would produce — without requiring the committed package and descriptor to be fresh. It is the CI mode for PRs that change rule sources without the artifacts.
- **`check-rule-revisions.py` gains `--pr`.** On source-only PRs the release-revision requirement is deferred to the community feed rebuild after merge; per-rule stable-ID and revision discipline is unchanged. PRs that do touch the descriptor, pushes to main and releases keep the full requirement.
- **Community rule validation picks the mode per PR.** PRs and merge groups that do not touch `release.json` or `community-rules.zip` are checked in sources mode; pushes to main, releases and artifact-touching PRs (including the rebuild PR) run the full freshness check, so a stale artifact can never ship.
- **Rule and detection PRs no longer conflict on the artifacts.** Each carries only its source files and tests; after merges the community feed rebuild PR regenerates both artifacts from main. `tests/rule-revisions.py` pins the contract: a source-only change passes sources mode and fails the full check, and regeneration passes both.
## Unreleased — The detection pack catches download commands and tag-split event handlers in values no parser decodes (#440)

- **New pack rules 600110 (class `shell-commands`) and 600120 (class `modern-xss`), each in its own file.** 600110 scores a download tool (`wget`, `curl`, `fetch`, `aria2c`, `lwp-download`, `tftp`) right after a shell separator or substitution, fetching a URL. 600120 scores an `on…` event-handler attribute whose name is split by an inserted tag, followed by a call. CRS already scores the plain forms in query and form values; the pack rules also see them when the value reaches the engine percent-encoded in a placement no parser decodes, such as a multipart form part. Prose naming the tools, documentation with a separator after the command, and markup with a closing tag after "on" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A multipart field that carries shell sessions or raw HTML snippets of this kind can now score. Exclude rule 600110 or 600120, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

## Unreleased — event handlers with entity-encoded call parentheses (#421)

- **A pack rule scores event handlers calling script sinks through entity-encoded parentheses.** A payload such as `&gt; src onerror=confirm&amp;lpar;1&amp;rpar;&lt;` carries no literal tag and no literal parenthesis — the angle brackets and the call are HTML character references, encoded once or more — so the tag-matching XSS filters and the paren-matching sinks do not see it; in a URL query the raw ampersands shred the payload across parameters, which is how both remaining GoTestWAF community-xss bypasses passed. Rule 600043 (class modern-xss, paranoia level 1, scoring only) matches an `on<name>=` handler followed by one of the known script sinks and the encoded opening parenthesis — named (`&lpar;`), decimal (`&#40;`) or hexadecimal (`&#x28;`), with any number of `&amp;` layers — across the raw undecoded request URI and the parsed arguments, names and body. Ordinary markup and prose (entity-encoded tags with no handler, parenthetical prose, an on-prefixed word before an equals sign, a handler calling an application function, a sink word in prose without a handler) do not match.
## Unreleased — Production deployment path that pins and verifies the image digest (#411)

- **`compose.production.yaml` deploys only a digest-pinned image.** The app service has no image default and no `pull_policy: always`: `AEGIS_IMAGE` must name an explicit `image@sha256:<digest>` reference, so a recreate or upgrade only ever happens when the operator changes the digest. `scripts/deploy-production.sh` is the setup command — it refuses to start without a digest-pinned `AEGIS_IMAGE` and otherwise runs `docker compose -f compose.production.yaml up -d` (extra arguments, e.g. `--force-recreate` on an upgrade, are forwarded). The `latest` quickstart stays and is labelled for evaluation.
- **The deployment guide documents the whole procedure:** finding the release digest, verifying its cosign keyless signature before deploying (the check fails on a tampered or unsigned digest), recording the currently running digest before an upgrade, upgrading to a new verified digest, rolling back to the recorded one, and the schema-compatibility rules that govern rollback.
- **`tests/production-deploy.py` verifies the properties end to end** against a disposable local registry and Compose project: the deploy script and the Compose file refuse to start without a digest-pinned `AEGIS_IMAGE`, a digest-pinned deploy recreates with the same image digest until the operator changes it, and the running container reports the pinned reference. `make production-test` runs it; the PR image workflow runs it on every build.
## Unreleased — the access spool drains past a deleted sealed segment (#409)

- **A record appended after kill-recovery is returned by the next read again.** Consuming the last record of a sealed segment unlinked the segment while the drain cursor still pointed at it; the next read resolved the cursor against a segment that no longer existed and reported the spool drained, so records in later segments — and everything appended after the restart on the same handle — never reached the database. `TestAccessSpoolKillRecovery` hit this once the child process had written enough to rotate, and the failure surfaced as an empty read for the post-recovery append. Unlinking the drained segment now moves the cursor to the next segment and the drain continues; deleting drained segments is unchanged.
- **The pending-events counter is restored on recovery.** The counter started at zero after a restart while the on-disk records were the replay backlog, so status reported 0 pending events with a full spool waiting, and the counter drifted negative as the replay drain consumed records. Opening the spool now sums the readable records' event counts, stopping at the first torn or corrupt record exactly where the drain's repair stops, so consume and repair subtract from a counter that holds those events.

## Unreleased — held-out efficacy responses that are neither block nor allow fail the run (#330)

- **A held-out response outside the block statuses (403/413/400) and the 2xx/3xx allows now counts as unresolved and fails the efficacy run.** Before, a 5xx under host load counted every attack in the affected sets as missed and every benign case as allowed while the run still passed. Unresolved cases are named per set in the RESULT line, the markdown report and a FAIL line before a non-zero exit; block and allow counts are unchanged for runs without them. The classification lives in a shared import-safe module (tests/efficacy_heldout_status.py) with a Python self-test and a Go wrapper in the `go test ./...` bar.
## Unreleased — The detection pack's call, apply and bind sink rules inspect XML and SOAP bodies (#390)

- **Pack rules 600090–600092 (class `modern-xss`) now also read XML element text and attribute values.** A body under `text/xml`, `application/xml`, `application/soap+xml` or a `+xml` type is parsed by the XML body processor, so its text reached neither `ARGS` nor `REQUEST_BODY`, and a sink such as `alert.call(null,1)` inside a SOAP element was not scored. The rules now add the `XML:/*` (element text, CDATA included) and `XML://@*` (attribute values) targets; the patterns are unchanged.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this change with the next community feed release. An XML API that carries JavaScript calling these functions through `call`, `apply` or `bind` in element text or attributes can now score; exclude rules 600090–600092 for that path if so.

## Unreleased — the race suite's config-backup tests no longer time out at login (#378)

- **A configurable bcrypt cost for tests.** The `Config` gains `BcryptCost` (zero = the production default 12, unchanged for every deployment); the integration tests set the cheapest sound cost because a race-enabled build on a small runner measures a cost-12 hash pair at ~2.1 seconds — past the test clients' timeout while the package runs in parallel. No production timeout or hash cost changed; the unknown-username timing dummy keeps the production cost.
## Unreleased — The detection pack catches SMTP session verbs injected after a line break (#389)

- **New pack rule 600022 (class `mail-command`).** After a CR LF or LF, it scores `QUIT` or `NOOP` alone on the line, and `HELO`, `EHLO` or LMTP `LHLO` followed by a dotted host name or an address literal (`[192.0.2.1]`, `[IPv6:…]`). Verbs are upper case, as for rule 600020. A line that continues into prose ("QUIT SMOKING NOW", "HELO is the SMTP greeting") and words such as "QUITO" do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get this rule with the next community feed release. A field where users paste raw SMTP transcripts can now score. Exclude rule 600022, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.

## Unreleased — deception response actions (#246)

- **Rules can answer with deception instead of a plain block.** Policy rule actions now include `divert`, `tarpit` and `decoy`, armed by the policy's optional `spec.deception_actions` settings block (`divert_upstream`, `divert_seconds`, `tarpit_seconds`, `tarpit_max_concurrent`, `tarpit_max_per_client`, `decoy_bytes`); saving a policy whose rules use one of these actions without its matching knob is rejected. Deception executes only under a block-mode policy, after the hard deny stages, and replaces the 403 a matching rule would otherwise return.
- **`divert` sends the client to an alternate upstream.** The matched client is proxied to the configured upstream through the gateway's forwarding machinery for the whole window (1–86400 s), sticky per client, site and policy; while the window is active their requests never reach the real application, and an unreachable divert upstream fails with 502 rather than falling back. The sticky table is capped (8192 clients) and expires.
- **`tarpit` holds the connection with a slow 200.** The response drips 16 bytes every 500 ms until the configured duration (1–300 s); concurrent tarpits are capped per replica (default 64) and per client (default 4), and past a cap the request degrades to an immediate plain block instead of holding another connection.
- **`decoy` serves a bounded fake page.** The generated HTTP 200 stays within the configured byte budget (1–65536) and echoes the probed path truncated and HTML-escaped.
- **Audited and bounded everywhere.** Access logs carry the `deception_divert`, `deception_divert_active`, `deception_tarpit`, `deception_tarpit_capped` and `deception_decoy` signals, and the response source is labelled `divert`, `tarpit` or `decoy`. A deception rule whose policy later lost its settings degrades to a plain block at compile, composed stacks take the first member's whole deception block, and the simulation gate answers a matched deception rule with the `block` verdict. The sealed snapshot cache format moves to 6, carrying the per-policy deception action settings.

## Unreleased — activity Load more cannot land a superseded filter's page (#357)

- **A Load-more request that is still in flight when the investigation filters change is dropped on arrival.** Its rows belong to the previous filter (appending them mixed two datasets in one table) and its cursor would have sent the next Load more into the previous filter's sequence, silently overwriting the fresh page's cursor. Both the access and audit lists take the guard.
- **The browser suite that covers this is deterministic now.** It previously waited only for the second-page rows to disappear, which the shell repaint a filter change triggers ("Loading workspace…") also satisfies — the wait could pass before the fresh request was issued, failing the suite about one run in three. The suite now waits for the fresh page's own rows, and a new section holds a Load-more response until the overlapping filter change has rendered, then asserts the superseded response lands nowhere (no rows, no cursor, no follow-up request).

## Unreleased — deception trap paths, stage 1 (#244)

- **Policies gain a `deception` option: bounded trap paths answered by the gateway itself.** A policy may declare up to 32 trap rules — a path pattern (prefix or exact, the same scoped-exclusion path semantics as endpoint rate overrides, at most 1024 bytes) and an optional canonical-uppercase HTTP method. A matching request is answered with a decoy — a standard 404 (default), an empty 200, or a static HTML page of 1–4096 bytes served as `text/html` with `Cache-Control: no-store` — and never forwarded upstream, so the application never sees the probe. The option is off unless the spec carries traps, applies per client scope like the rest of the policy, stacked scopes concatenate their trap lists (past 32 rejected at save), and bypass-listed clients never match traps. Unknown keys at both nesting levels are rejected by name; an explicitly empty trap list is the off state.
- **Every trap hit records the `trap_path` client-risk signal (default weight 8).** The signal feeds the existing risk scoring — evidence key `trap_paths` — making it the sixth signal class alongside rule hits, scanner paths, upstream 4xx, challenge failures and rate denials; the Redis/Dragonfly risk operation, its Lua script and the shared counters' wire format widen from five to six counts per slot in lockstep.
- **The policy editor gains a structured Deception traps editor** under Shared protection, with an opt-in **Load suggested starter list** — 11 common probe paths (`/.env`, `/.git/`, `/wp-login.php`, …) shipped in `web/src/suggested-traps.json`. A repository test asserts every suggested entry is a valid trap and that no legitimate-corpus path the efficacy suite replays matches any of them, so neither file can drift into a false positive.
- **Stage 1 of the deception epic (#243).** Robots.txt `Disallow` merging (`robots_ignored`) and HTML/form honeypot injection (`honeypot_field`) are tracked as follow-up issues in the same milestone.

## Unreleased — protocol coverage investigation (#241)

- **WebSocket frames, binary gRPC and HTTP/3 are priced.** A design document (docs/protocol-coverage.md) covers, per protocol, the attacks carried, what inspection needs in this architecture, measured or estimated costs, failure modes and a recommendation with its follow-up scope: a bounded, sampled inbound WebSocket frame inspector (the prototype measures frame parsing at ~0.3 µs and a full engine transaction at ~1.1–1.8 ms per message, so unsampled per-frame inspection is priced out); a schema-less gRPC string-extraction tier now with the descriptor tier linked to the API-contract import path and reflection rejected; and HTTP/3 terminated at the gateway on the same handler with opt-in Alt-Svc, refused 0-RTT and the UDP DoS engineering as the real work. Prototype benchmarks (internal/app/protocol_coverage_benchmark_test.go) run against the real managed-inspection engine; docs/limitations.md links the investigation.

## Unreleased — access-evidence sequence and loss accounting, stage 1 (#273)

- **Every access event carries a replica id and a per-replica sequence number (schema 38).** All three emission sites stamp both at emission, before the writer queue is checked, so an event dropped by a full queue still consumes its sequence — a gap in the persisted `access_logs` sequence is detectable by any reader. Stored rows, the CSV/JSON export, the stdout security-telemetry stream and evidence re-exports all carry `replica` and `sequence`, with a composite index on `(replica, sequence)`.
- **Drops are counted by cause.** The single dropped counter becomes `queue_full`, `database_unavailable` and a `crash_recovery` bucket that stays zero until the stage-2 replay work lands. The invariant each replica satisfies is `generated = persisted + dropped`.
- **The counters are surfaced everywhere.** `GET /api/status` reports `dropped_access_logs`, `dropped_access_logs_by_cause` and `access_events_generated`; the dashboard overview aggregates the same per-replica numbers from heartbeat rows; Prometheus exposes `aegis_access_logs_dropped_by_cause{cause}` and `aegis_access_events_generated` alongside the existing total. A new `access_log_loss` alert kind (global-only, like `management_plaintext_non_loopback`) fires on any events a replica lost in the window, with per-replica counts and causes in the details, evaluated from heartbeat deltas.
- **No new loss can hide.** Queue-full drops at the three emission sites, batch insert failures and writer-drain failures all increment their cause counter; the sequence numbers the dropped events consumed make the loss visible in the row data too, not only in the counters.
- **Upgrade note.** Existing rows backfill with `replica ''` and `sequence 0`; gaps in historical rows are not asserted. Delivery, fault-injection and crash-replay instrumentation are stage 2 (tracked separately).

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

## Unreleased

Unreleased entries live in [changelog.d/](changelog.d/) as one fragment per
change; `python3 scripts/changelog.py preview` renders them and the release
workflow assembles them into the dated sections below. Do not edit this file
for unreleased changes — add a fragment.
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
