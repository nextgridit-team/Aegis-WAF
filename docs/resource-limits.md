# Resource limits

Aegis bounds the work one request, one client and one replica can drive. This
page lists every such limit, its default and how to change it. Limits marked
**fixed** are compile-time constants: changing one is a code change that
should come with a field measurement from the [resource-exhaustion harness](#measuring-the-bounds).
Per-policy settings are edited in the dashboard or through the management API;
environment settings are deployment variables ([deployment](deployment.md#runtime-and-bootstrap-settings)).
Detailed behavior lives in the guide each section links to.

## HTTP listeners

Each replica runs three `net/http` listeners: public HTTP, public HTTPS and
the management listener. The same listener bounds apply to all three, except
where noted. Checked by the connection- and parser-level attacks in
`tests/resource-exhaustion.py`.

| Limit | Default | How to change |
| --- | --- | --- |
| Open public connections (both public listeners together) | `min(container memory / 4 / 128 KiB, 75% of the open-file limit)`: the memory-derived budget is clamped 64–1,000,000, then the 75% open-file cap is applied and can lower the total further, even below 64; 4096 when neither limit is readable (a 2 GiB container with an unlimited file count gives 4096). A 1,000-connection heap measurement of idle loopback connections is 79.0 KiB each plaintext and 94.0 KiB each TLS, so the budget holds about 1,000 idle connections in 125 MiB. The management listener is never counted and keeps its own reserve | `MAX_OPEN_CONNECTIONS` env var |
| Open public connections per client address | one eighth of the total limit, clamped 64–1024 and never above the total; addresses in any application's trusted-proxy list are exempt because one proxy address carries many visitors | `MAX_CONNECTIONS_PER_ADDRESS` env var |
| Container memory pressure guard | new public connections are refused at 90% of the container memory limit (cgroup v2 `memory.max`, v1 fallback) and admitted again below 85%; the Go runtime memory limit is lowered to 85% of the same limit unless `GOMEMLIMIT` is set | fixed (`internal/app/memory_guard.go`) |
| Connection admission refusals | counted by cause (`total`, `per_address`, `memory`) in metrics, `GET /api/status` and the `connection_limit_reached` alert trigger; no log line is written per refused connection; the counts are per replica in memory and a restart clears them | fixed |
| Request-header read timeout (also the TLS handshake timeout) | 10 s | fixed (`internal/app/listener_chain.go`) |
| Whole-request read timeout (slow bodies) | 60 s | fixed |
| Idle keep-alive timeout | 90 s | fixed |
| Request line + header bytes (`MaxHeaderBytes`) | 1 MiB | fixed |
| HTTP/2 concurrent streams (`SETTINGS_MAX_CONCURRENT_STREAMS`) | 250 per connection (Go `http2` default); further streams get `RST_STREAM REFUSED_STREAM` | fixed |
| HTTP/2 header-list size (HPACK output, CONTINUATION and HPACK bombs) | 1 MiB decoded header-list budget following `MaxHeaderBytes`; a header block that decodes past the budget is truncated and answered 431, and encoded frames past it close the connection with `GOAWAY PROTOCOL_ERROR` (a malformed HPACK block gets `GOAWAY COMPRESSION_ERROR`) | fixed |
| HTTP/2 rapid reset | 100 client `RST_STREAM` frames per connection in a 10 s window: past the budget the connection is closed, with `GOAWAY` `ENHANCE_YOUR_CALM` (11) when the server is between frames, and the reset stream is not processed | fixed |
| Request `Content-Encoding` decompression | none: Aegis decodes no compressed request bodies; a compressed body is inspected as opaque bytes within the body limit (and rejected by the content-type or parse rules when it does not parse) | fixed |
| TLS ClientHello peek for opt-in fingerprinting | 64 KiB | fixed |
| Internal proxy copy buffer | 32 KiB per direction | fixed |
| Graceful-shutdown drain | 15 s | fixed |
| Management JSON request body | 2 MiB | fixed |
| Configuration import body | 32 MiB | fixed |
| MCP request body | 2 MiB | fixed |
| MCP concurrent requests | 64 admitted per replica with 24 per key and 16 authorization checks; a request waits up to 2 s for a slot, then HTTP 429 with `Retry-After: 1`; simulations keep 2 per replica | fixed |
| Bot-challenge submission body | 4 KiB | fixed |
| Application-access (OIDC/LDAP) callback bodies | 16 KiB and 4 KiB | fixed |
| Forwarded identity headers | at most 100 groups; 8 KiB per field value and 8 KiB combined groups; custom header names at most 128 bytes; over a limit the request is refused with 403 | fixed |
| Signed identity token | lifetime 15–300 s (default 60); ES256 signing key rotated every 24 h and retained in the JWKS for at least 2 h after rotation; 8 KiB each for subject, user name and email, 100 groups and 8 KiB of JSON groups, 16 KiB per serialized token; over a limit the request is refused with 403 | `identity_token.ttl_seconds`; key lifetimes fixed |
| Upstream transport idle connections | 200 total, 20 per host, 90 s idle | fixed |
| Upstream TLS handshake / response-header timeout | 10 s / 30 s (streaming profiles: 2 min response headers) | fixed |

Binary WebSocket messages, binary gRPC and unsupported content types are not
body-inspected; client WebSocket text messages are inspected in Observe or
Block, and a Block message is held until its check completes (bounded to 5
seconds or twice the message-size limit plus 4 KiB of frame bytes)
([protocol coverage](protocol-coverage.md)).

## Request and response inspection

These limits are per policy under **Signature protection**; the full behavior
is in [body inspection controls](body-inspection.md).

| Limit | Default | How to change |
| --- | --- | --- |
| Inspected request-body limit | 64 KiB for custom policies, 1 MiB for the included baseline; range 4 KiB–1 MiB | policy `managed_signatures.body_limit_bytes` (UI: Signature protection → Body and response inspection) |
| Request body argument limit | 1,000 values (1–10,000); rule 200005 bodies, 200004 query strings | policy `managed_signatures.argument_limit` |
| Multipart body part limit | Policy argument limit: 1,000 parts by default, fields and file parts counted together; a streaming count past the limit is rejected with rule 200005 before the engine parses the body | policy `managed_signatures.argument_limit` |
| Multipart pre-scan allocation | Bounded by the part limit: a sub-1 MiB body with 12,000 parts stays under 32 MiB per request (measured about 3 MiB in Block and 6 MiB in Observe); guard test `internal/app/multipart_limit_test.go` | fixed |
| Literal-envelope batch bound | GraphQL string literals, upload names and decoded values are inspected in batches that each stay under the policy's argument limit; a pass needing more than sixteen batches records inspection `literal_limit` and rejects in Block. The largest documented batch (16 GraphQL documents, 4,096 literals) needs five batches under the default limit (measured in `BenchmarkGraphQLLiteralBatch` and `BenchmarkGraphQLUnwaivedLiteralBatch`); a GraphQL batch over the document cap has the literals of its parsing values inspected under the same bound, and so do the literals the `operations` field of a multipart GraphQL upload contributes (its query members' document literals and its variables members' text values, every member the JSON writes, one JSON read over each field value bounded by the request body limit) | batch size: policy `managed_signatures.argument_limit`; batch count: fixed |
| Oversized request action | Reject with 413 in Block; `process_partial` inspects the prefix and forwards the full body | policy `managed_signatures.body_limit_action` |
| CRS paranoia level | 1 (range 1–4) | policy `managed_signatures.paranoia_level` |
| Inbound / outbound anomaly threshold | 5 / 4 (range 1–100) | policy `managed_signatures.inbound_threshold`, `managed_signatures.outbound_threshold` |
| Response inspection mode | Off | policy `managed_signatures.response_mode` |
| Inspected response-body limit | 256 KiB (4 KiB–1 MiB) | policy `managed_signatures.response_body_limit_bytes` |
| Shared inspection reservations (request prefix, response prefix, streaming window) | 64 per replica; enforcing saturation answers 503, Observe records and allows | fixed |
| Reservations held while waiting for request-body bytes | 16 per connection and 32 per client address (a quarter and half of the pool, at least one); a connection from a trusted proxy with a reliable client address is counted by client address only, where that address is the resolved client address the request presents, so the per-connection bound is not applied to the connection many clients share; over-bound requests answer 503 in Block, Observe records busy and allows | fixed |
| Buffered response-body deadline | 5 s | fixed |
| Streaming inspection window | 4,096–65,536 bytes, capped by the response limit (new policies 8,192) | policy `managed_signatures.stream_window_bytes` (UI: API methods and stream inspection) |
| Accepted request methods (explicit list) | automatic endpoint defaults; explicit list up to 16 methods | policy `managed_signatures.allowed_methods` |
| Accepted content types allowlist | CRS default families; add up to 16 `type/subtype` tokens | policy `managed_signatures.allowed_content_types` |
| Rule exclusions | up to 100 rule IDs per policy (`excluded_rule_ids`); 32 scoped entries, 20 IDs and 16 parameter names / client CIDRs each; 30-day maximum lifetime | policy editor → Signature exceptions |
| XML structure inspection | document 8 MiB, 1M tokens, 64 KiB per directive, 64 XML-looking values per request, 256 KiB per value | fixed; policy switches `xml_inspection`, `xml_inspection_strict` |
| Base64 / URL decode chains | 2 layers, 8-byte minimum value, 64 KiB per value, 256 KiB decoded text and 512 values per request | fixed |
| Header value inspection | 64 values, 16 KiB per value | fixed |
| Path inspection | 32 segments, 4 KiB per segment | fixed |
| GraphQL document parsing | 64 KiB, 20,000 tokens, depth 64, 256 literals, 16 documents per request | fixed |
| GraphQL escaped literals in refused values | the request body limit for one linear read; the literal envelope (sixteen batches) | fixed |
| SAML XML parsing | 8,192 tokens, depth 32, 256 values | fixed |

## Rules, policies and compiled engines

| Limit | Default | How to change |
| --- | --- | --- |
| Native rules per application / workspace | 100 / 1,000 | fixed |
| Distinct assigned rules per workspace | 10,000 (each policy holds at most 100 rules; applications sharing a policy share its compiled rules) | fixed (`internal/app/policy_validation.go`) |
| Conditions per rule, UTF-8 bytes per condition string, `in` choices, regex capture groups | 12 / 512 / 32 / 32 | fixed |
| Declarative rule facts (value size, repeated values) | 4,096 bytes / 32; larger or repeated facts are unknown | fixed |
| Declarative JSON inspection | 64 KiB + 1 sentinel byte, 16 nesting levels, ~512 value tokens | fixed |
| Compiled managed-engine memory budget | 4 GiB per replica (64 MiB–64 GiB); one bundled CRS engine costs roughly 54 MiB (estimate: 8 MiB + 80 KiB/rule) and evicts least-recently-used; simulation runs use a per-run cache under the same budget and close their families when the run ends | `MANAGED_ENGINE_MEMORY` env var |
| Policy-change memory growth (release check) | 8 MiB live-heap growth between the first and last rest over 960 policy changes; validation compiles and evicted engines release their memoized-pattern ownership | fixed; `make memory-check` |
| Curated managed artifacts | 64 installed | fixed |
| Rule-feed source rule cap | 2,000 rules per source (1–2,000) | `RULE_FEED_SOURCE_LIMIT` env var |
| Stored community rule budget | 2,000 rules workspace-wide (1–20,000) | `COMMUNITY_RULE_BUDGET` env var |
| Community rule package | 20 sources, 4 KiB descriptor, 2,000 rules, 8 MiB compressed and expanded, 64 KiB per member, 30 s overall and 20 s per-request download, 12 h retry | fixed |
| Stacked policies in one client scope / assignments per application | 4 / 10 | fixed |
| Endpoint rate overrides per policy | 32 | fixed |
| Canary credentials per policy | 20 live credentials; 256 candidates, 512-byte value, 256 KiB body, 512 fields, depth 8 | fixed |
| Deception traps / decoy content | 32 traps, 1,024-byte pattern, 4,096-byte decoy content; 512-byte decoy path | policy deception settings |
| Deception hidden link | 16 route patterns of 1,024 bytes; complete UTF-8 `text/html` `200` GET answers within the 256 KiB default response buffer limit; one hidden link per page | policy `deception.hidden_link` |
| Deception honeypot field | 16 route patterns of 1,024 bytes; complete UTF-8 `text/html` `200` GET answers within the 256 KiB default response buffer limit; up to 16 hidden fields per page; 1 MiB POST form body for field removal, with larger form bodies passed through unmodified | policy `deception.honeypot_field` |
| Deception robots.txt traps | 256 cached sites, 32 Disallow and 32 Allow entries per file, 64 KiB file, no redirects, refresh 60–86,400 s (default 3,600); merged Disallow rules share the 32-trap cap | policy `deception.robots_txt` |
| Tarpit concurrency | 64 concurrent, 4 per client, 8,192 diverted clients | policy `deception_actions` |

## Flood, bot and connection controls

| Limit | Default | How to change |
| --- | --- | --- |
| Per-client request rate / burst | policy default 20/s, burst 60 (site defaults 1,000/s, burst 2,000); range 1–100,000/s, burst up to 1,000,000 | policy or application protection settings (UI: Bot & flood protection) |
| Application-wide request rate / burst | 1,000/s, burst 2,000; range 1–1,000,000/s, burst up to 2,000,000 | same |
| Concurrent upstream requests (connection limits) | disabled by default; when enabled 100 per application / 10 per client (1–10,000, per client no more than the application cap) | policy `connection_limits` |
| WebSocket control | off for existing policies, observe for new policies; 64 KiB message, 100 messages/s per socket, 10 open sockets per client (1–10,000); full-check work budget: 2 s/s per socket, 4 s/s per client, a quarter of the replica's CPU cores per second (at least 1 s) | policy `websocket` (UI: WebSocket protection) |
| Maximum upstream request duration / idle time | 900 s (1–86,400) / 60 s (1–3,600) | policy `connection_limits` |
| Trusted proxies, flood exemptions, bot exemptions | 32 / 128 / 128 CIDR entries | application protection settings |
| Forwarded `X-Forwarded-For` parts parsed | 32 | fixed |
| Local flood/risk limits | 100,000 identity buckets per limiter; beyond the cap a first-time client is admitted unmetered and tagged `flood_capacity_exceeded` | fixed; configure [shared rate state](shared-rate-state.md) (Redis/Dragonfly) to lift the local cap |
| Shared-backend rate state | 100,000 live buckets per namespace; lookup deadline 20–250 ms, default 100 ms; pool 32 connections | UI: System → Rate-limit state |
| Bot challenge and clearance state | 10,000 live challenges, 100,000 clearances, 10,000 cached clearances per replica; 10 challenges per client-IP/application per minute, 20 media reads per challenge; 5-minute expiry, 5 attempts | policy `bot_challenge`; state caps fixed |
| Verified-crawler lookups | 8,192 cache entries, 6 h TTL, 4 lookups/s, 3 s timeout | fixed |
| Bot intelligence behavioural state | 256 applications; 4,096 sessions per application (15-minute idle expiry, 64 page paths per session); 256 endpoint classes and 2,048 transitions per application (24 h expiry); one static-asset flag per application; 8,192 bot reputation records per application (6 h idle expiry, 30-minute half-life) | policy `bot_intelligence` modes (off/signal per group) |

The request limits count in one order, narrowest budget first: the client's own budgets (its address and a per-client endpoint override, charged together), then the fingerprint budget, then a site-wide endpoint override, then the application-wide budget. A request is counted against the application-wide limits only after the client's own limits allow it, and a budget the request never reached reports nothing. Observe counts exactly like Block. Both the local and the shared Redis/Dragonfly backend apply the same order in one atomic step.

## State tables

These per-replica tables fold or drop beyond their caps instead of growing
with attacker-chosen cardinality.

| Limit | Default | How to change |
| --- | --- | --- |
| Client-risk records | 100,000 per limiter; further clients are admitted unscored and tagged `risk_capacity_exceeded`; TTL is ten half-lives bounded to 1–72 h | fixed; [client risk scoring](client-risk-scoring.md) settings: mode, weights 0–100, half-life 300–86,400 s (default 1,800), thresholds 1–100,000 (log 10, challenge 25, block 50, long block 100), block minutes 1–1,440 (default 10), escalation factor 1–10 (default 2) |
| Client-risk list reads | 100 rows per page, 256-row window, 5,120-row scan cap | fixed |
| Field-learning inventory | 256 applications, 256 endpoints per application, 64 fields per endpoint, 128 distinct clients per field, 32 captured fields per request, 128-byte names, 4,096-byte value prefix, 16 shape buckets per field, 24 h TTL; one review decision per proposed draft id, bounded by the observed field inventory; the drift report is derived from those summaries and declarations, with no stored state of its own | policy `field_learning` mode (off/observe) and thresholds (min_samples 1–100000, min_clients 2–128, window_seconds 60–86400) |
| Path-class inventory | 256 classes per application, 256 applications, 256-byte class text, 64-byte segment prefix; overflow folds into `other` | fixed |
| Request metric series | 4,096 status/rule pairs plus up to 501 overflow series | fixed |
| Canary evaluation queue | 256 records | fixed |
| Saved searches | 50 per workspace, 120-character names | fixed |
| Address objects and groups | 1,024 objects, 128 groups, 128 members per group | fixed |
| Address bulk import | 1,024 entries per call, 1,024 objects and 128 groups total inventory, 128 members per group; one 1,024-entry import creating 1,024 objects and 8 groups measured 98 ms end to end against PostgreSQL 18 ([benchmarks](benchmarks.md#address-bulk-import)) | fixed |
| OpenAPI contract store | 2,000 paths, 16,000 endpoints, 64 parameters, 32 content types, 32 reference depth, 10,000 reference resolutions, 1,024-byte path, 16 MiB stored | fixed |
| API contract enforcement | 64 endpoint-scoped exceptions per application, 32 rule names per exception, 1,024-byte path or prefix, 32-byte method; each class `observe` (default) or `block` | `PUT /api/sites/{id}/api-contract/enforcement` |
| API contract agent reads | violations window 1–1,440 minutes (default 60), 1–50 endpoints per read (default 10), 8 top rule/field counts per endpoint; undeclared 1–256 rows per read (default 50); summary is fixed-size | fixed |
| Access-log pages and exports | 200 rows per page, 10,000-row export cap, 512-byte filter text, 256-byte cursor | fixed |
| Alert notification channels | 32 destinations | fixed |

## Logging, evidence and background work

| Limit | Default | How to change |
| --- | --- | --- |
| Access intake queue / database queue | 8,192 events / 8 batches of 1,000 events (64 batches with the spool) | fixed |
| Optional evidence captures pending | 64 per replica | fixed |
| Traffic-log retention / audit retention | 24 h default on new installations, existing values kept (1–8,760) / 720 h default, never below the traffic window | UI: System → Logs & retention (`PUT /api/log-settings`; `audit_retention_hours` also accepts 0 to keep the current audit window) |
| Access spool | `ACCESS_SPOOL_MAX_BYTES` 64 MiB (1 MiB–1 GiB), `ACCESS_SPOOL_MAX_AGE` 24 h (1 m–168 h) | env vars, spool enabled by `ACCESS_SPOOL_DIR` |
| Sealed snapshot cache | 64 MiB file limit; `SNAPSHOT_CACHE_MAX_AGE` 24 h (positive, ≤168 h) | env vars |
| Prometheus scrape handling | 4 concurrent scrapes, 5 s per scrape | fixed |
| Capture sampling | every request (1 in 1), at most 60 samples/minute, 24 h expiry; ranges 1–10,000, 1–600/minute, 1–168 h; 2 values × 192-byte previews per field, 16 KiB per sample | UI: Traffic → Capture settings |
| Configuration propagation | every 2 s | fixed |
| ACME worker | 5 s poll, 5-minute attempt bound, 2-minute DNS propagation wait | fixed |
| Log maintenance | cleanup batches of 1,000 rows, 10 batches per pass, 8 catch-up passes, 5 s interval when caught up | fixed |
| Storage samples | one shared sample a minute, newest 1,440 rows (24 hours); failures leave gauges at their last value | fixed |
| Key-rotation re-seal | batches of 100 rows with 50 ms pauses, 30 s idle exit | fixed |
| Administrator sign-in throttling | 20 attempts per peer per 10 minutes, 200 globally per minute | fixed |
| Administrator password hashing | bcrypt cost 12; MFA ticket 5 minutes, 5 attempts; 10 recovery codes; sessions 12 h | fixed |
| Database connections per replica | 20 | fixed |
| Management work slots | 8 identity lookups, 4 upstream tests, 2 notification tests, 2 simulations, 8 bot jobs | fixed |

## Measuring the bounds

`tests/resource-exhaustion.py` runs these attacks against an isolated Compose
stack (random localhost ports, its own network, no external targets) and
records for each attack the limit that stopped it, peak memory, CPU,
goroutines, file descriptors, concurrent legitimate-client latency and whether
the request failed closed or reached the upstream. The short mode is suitable
for CI; the default long mode waits long enough to observe the 60 s read and
90 s idle timeouts and the 100,000-entry state caps.

`tests/flood-test.py` extends that harness with floods against two applications
while normal visitors use both, recording visitor success and wait times,
memory, CPU, open connections, database growth, lost log entries, recovery
time and dashboard/API/MCP availability; see
[Flood test and capacity](flood-results.md) for the measured results and goals
in plain words.

```sh
# Short run (about three minutes); needs Docker, Node and Python 3.
python3 tests/resource-exhaustion.py --short --out /tmp/exhaustion-short

# Full run (about eight minutes).
python3 tests/resource-exhaustion.py --out /tmp/exhaustion
```

The report is written as `resource-exhaustion-report.json` and
`resource-exhaustion-report.md`. `make resource-test` runs the short mode with
a locally built image. Exit status is 1 only for a hard failure: a harness or
attack error, a replica crash, restart or OOM kill, peak RSS within 5% of the
container limit, or any canary-marked request reaching the upstream. Service
degradation such as legitimate 503s or latency above 2 s is recorded as a
finding in the report without failing the run, so the short mode can run in CI
while known findings stay tracked. Limits that cannot be configured from the
operator surface are listed above as fixed; changing one is a code change
reviewed against the
[engineering standard](engineering-standards.md#3-input-is-validated-at-trust-boundaries-and-request-sized-work-is-bounded).

The connection admission default is measured separately without Docker:
`AEGIS_CONNECTION_MEMORY_CHECK=1 go test ./internal/app -run '^TestConnectionAdmissionIdleMemory$' -count=1 -v`
opens 1,000 idle loopback connections and reports the live-heap delta per
connection (about 79 KiB plaintext and 94 KiB TLS on amd64). The 128 KiB
sizing budget leaves headroom for runtime and TLS state per connection.
