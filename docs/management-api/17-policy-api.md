## Policy reads and summaries

- `GET /api/policies` returns the complete policy definitions by default: each entry carries `id`, `revision`, `spec`, `created_by`, `updated_by`, `client_risk_zero_weights_notice`, `community_selection_notice`, `built_in_key`, `built_in`, `applications` (`site_id`, `source_cidrs`, `priority`), any compact `community_selection_offer` (`recommended_count` and `rules_that_would_go_count` only), and `rule_set_update`/`rule_set_rollback`/`rule_set_watch` when present.
  Pass `summary=true` for the compact list: each entry carries `id`, `name`, `mode`, `revision`, `created_by`, `updated_by`, `built_in_key`, `built_in`, `applications`, `client_risk_zero_weights_notice`, `community_selection_notice`, the compact `community_selection_offer` when present, the same optional `rule_set_update`/`rule_set_rollback`/`rule_set_watch`, and `counts` (`rules`, `exclusions`, `groups`) with no `spec`.
  `created_by` is the actor of the earliest recorded revision and `updated_by` is the actor of the stored `revision` (an administrator name or `agent-key:<id>`).
  `rules` counts stored community mitigation rules plus group rule entries, `exclusions` counts `excluded_rule_ids` plus `scoped_exclusions`, and `groups` counts native policy groups.
  MCP `list_policies` returns this summary list by default and `{"detail":"full"}` returns the complete list; policy count is bounded by hardware, not by a product cap, and summary rows omit the rule snapshots that make complete definitions large.
- `GET /api/policies/{id}` reads one complete policy by id in the same shape as a complete list entry, `{id, revision, spec, created_by, updated_by, client_risk_zero_weights_notice, community_selection_notice, built_in_key, built_in, applications, community_selection_offer?, rule_set_update?, rule_set_rollback?}`; a missing policy returns 404 and a scoped caller only sees policies assigned to its applications.
  Its `community_selection_offer` carries `current`, `recommended`, `preview:{available, query}` and `rules_that_would_go` with each rule's `rule_id`, `entry_id` and `name`.
  `preview.query` fetches the recorded-traffic effect from `GET /api/policies/{id}/rule-set-update` (`community_selection=recommended`); the dashboard shows the counts in the list, loads this read when the person opens the offer and switches through the ordinary policy update.
  MCP `get_policy` mirrors it by id and is the full policy read for agents; `list_policies` first, then `get_policy` for the policy being changed.

## Policy rule set updates

A policy keeps the exact managed signature set it was saved with, so after an Aegis upgrade it continues on the older bundled OWASP CRS set until explicitly switched.
Policy reads carry `rule_set_update` while that is true: `{set_id, set_name, current_version, available_set_id, available_version, security_fixes, curated, needs_review, review_reason?, switch_available}`.
Both versions are named and `security_fixes` says whether moving to the bundled version includes upstream security fixes; bundled old sets report `switch_available:true`, while curated sets report `curated:true`, `needs_review:true`, `switch_available:false` and a review reason because their selected detections must be compared with the changed source.
`rule_set_rollback` appears after a switch as `{switch_id, from_set_id, from_version, to_set_id, to_version}`.

- `GET /api/policies/{id}/rule-set-update` (read scope) returns the notice, the exact `incompatible_exclusions` the switch would drop (each `{rule_id, path_prefix?, parameters?, client_cidrs?}` for a rule id or `{category, path_prefix?, parameters?, client_cidrs?}` for a rule category), the current rollback if any, and `recorded_traffic` for the applications assigned to the policy.
  `recorded_traffic` carries `{lookback_minutes, covered_applications, sampled_requests, sample_truncated, evaluated_requests, newly_blocked, newly_unblocked, unknown_requests, unknown_path_not_recorded, warnings}`.
  It re-evaluates recorded access rows under the current and candidate snapshots using retained metadata and opt-in captured fields only; requests without a captured path or a reconstructable signature decision count as unknown, and the warnings state that request bodies, unrecorded headers, live rate counters, connections, browser clearances and upstream responses are not recorded.
  Optional query parameters `lookback_minutes` (1–1440, default 60) and `max_events` (1–500, default 100) bound the preview.
  `community_selection=recommended` evaluates the offered community selection change instead of a managed set switch on the same recorded-traffic shape: the candidate carries the Recommended community rules for a following policy on All available, `community_selection` names the requested selection, and `recorded_traffic` is computed as above; another value returns 400 and nothing is written.
  At most two previews compute at once per replica; a further concurrent call answers 429 with `rule set preview capacity busy; retry`.
  The preview is read-only and writes no policy state.
- `POST /api/policies/{id}/rule-set/switch` with body `{revision}` switches the policy to the bundled set in one step: sensitivity, limits, modes and exclusions present in the new set are kept, exclusions that no longer fit are dropped and returned as `dropped_exclusions` (show them before switching from the preview), the bundled set is loaded if needed, the stored revision and history advance, and `policy.rule_set_switched` is audited.
  It returns `{id, revision, switched:true, set_id, version, dropped_exclusions}`.
  A stale revision returns 409, a curated set returns 409 with its review reason, and a policy already on the bundled set returns 409.
- `POST /api/policies/{id}/rule-set/rollback` with body `{revision}` returns to the previous set and its complete prior managed-signature settings in one step, restores exclusions the switch dropped, advances the revision and history, and audits `policy.rule_set_rolled_back`.
  It returns `{id, revision, rolled_back:true, set_id, version}`.
  No open switch or a policy changed since the switch returns 409.
  Both write routes use the normal policy permission: MCP `enforce` scope and the exact-candidate simulation receipt for agents.

### Opt-in rule set watching

A policy can opt in to watching a newer bundled rule set on live traffic before switching to it.
The setting is off by default and lives beside the policy as `rule_set_watch`: `{enabled, window_minutes, min_compared_requests, allowed_result, disabled_reason?, cost, state, comparison?, comparison_reason?, latest?}`.
`cost` states the measured overhead next to the setting (`{per_request_ms, engine_memory_mib}`); `state` is `off`, `waiting`, `watching`, `kept`, `switched` or `stopped`; `latest` carries the newest run `{watch_id, status, from_set_id, from_version, to_set_id, to_version, window_minutes, min_compared_requests, allowed_result, started_at, window_end, decided_at?, decided_by?, compared, newly_blocked, newly_allowed, would_change, dropped, decision_reason?}`.
`dropped` counts comparisons the recorder could not persist (a full buffer or a failed write); the decision waits for the recorder before it reads the counters, and an incomplete count never allows a switch.
The setting object appears when an update is available or a setting/run exists.

- `GET /api/policies/{id}/rule-set-watch` returns the setting with its defaults when absent (`window_minutes` 60, `min_compared_requests` 20, `allowed_result` `clean`, `state` `off`).
  While a run is open, `comparison` is `active` or `inactive` with `comparison_reason` (`active_revision_inspects_nothing` or `pending_revision_inspects_nothing`); a zero summary under an inactive comparison is not a clean result.
- `PUT /api/policies/{id}/rule-set-watch` with body `{revision, enabled, window_minutes?, min_compared_requests?, allowed_result?}` saves the setting for the policy's current revision (stale revision 409).
  `window_minutes` is 1–1440, `min_compared_requests` 1–1000000, and `allowed_result` is `clean` (no request changes its block/allow outcome) or `exact` (no matched rule set changes either).
  Enabling a policy whose current set is older than the bundled set starts watching immediately: the newer set only observes beside the current one and the current set keeps protecting responses.
  Enabling when no newer set is bundled stores the opt-in and waits; a newer bundled set starts watching automatically.
  The same route with `enabled:false` stops an open watch.
  Curated sets return 409 with their review reason.
  Both routes are administrator-session only and are absent from the MCP operation catalog.
- At the watch window end the run is decided once, after the recorded comparisons are persisted: fewer than `min_compared_requests` compared requests keeps watching and says so (`policy.rule_set_watch_continued`);
  any request the newer set would newly block, any request blocked today that would get through, or any comparison the recorder could not count refuses the switch and reports the counts (`policy.rule_set_watch_kept`, and automatic watching for that target set pauses until the setting is turned on again); otherwise the policy switches to the bundled set through the normal policy save path, audits `policy.rule_set_switched` and `policy.rule_set_watch_switched`, and keeps the one-step return row.
  Watch start is audited as `policy.rule_set_watch_started`; stopping as `policy.rule_set_watch_stopped`.
  Returning to the previous set turns an enabled setting off with `disabled_reason: "rolled_back"` and audits `policy.rule_set_watch_disabled`, so no further automatic switch happens until the setting is turned on again; a setting that was already off is left unchanged.

## Policy API methods, stream windows and connection limits

Policy `spec.managed_signatures` accepts optional `allowed_methods` (up to16 uppercase HTTP method names; omitted/empty uses host-profile defaults), optional `allowed_content_types` (up to 16 lowercase `type/subtype` tokens without parameters, extending the built-in form/JSON/XML families; omitted/empty uses host-profile defaults, where API/SSE adds NDJSON, octet-stream and CSP-report; types outside the parsed families are forwarded as raw bytes and never parsed as text arguments) and `stream_window_bytes` (4096–65536, or0/omitted to preserve the legacy host fallback).
API/SSE automatic defaults add PUT/PATCH/DELETE to the bundled web GET/HEAD/POST/OPTIONS; explicitly configured method lists are enforced natively by the gateway (policy mode block rejects, observe signals `method_would_block`) and do not depend on CRS911100 being selected, so excluding the rule or running without managed signatures does not disarm them.
Profile defaults for API/SSE hosts remain tied to managed-signature inspection.
Explicit lists match exact tokens.
Selecting API/SSE never disables request attack signatures.

Policy `spec.websocket` optionally accepts `{mode,allow,allowed_origins,max_message_bytes,max_messages_per_second,max_open_per_client}`.
`mode` is `off`, `observe` or `block` (`off`/omitted keeps today's behavior; a newly created policy without the block starts in `observe`, and an update that omits the block keeps the policy's stored block; send an explicit `mode` such as `off` to change or disable it), and policy Off pauses it while policy Observe caps Block to Observe.
`allow` (default true) refuses WebSocket upgrades when false; `allowed_origins` lists up to 32 exact `http`/`https` origins, and an empty list allows only the request's own origin (requests without an `Origin` header pass).
`max_message_bytes` is 1024–16777216 (default 65536) of wire payload bytes per message, `max_messages_per_second` is 1–100000 (default 100) per socket per second, and `max_open_per_client` is 1–10000 (default 10) per application, selected policy and replica.
Block refuses a disallowed or cross-origin upgrade with 403 and a socket-cap handshake with 429, then closes a violating socket with close code 1009, 1008 or 1002 (1007 for an invalid text payload); Observe records the matching would-close or origin signal and continues.
Client text messages are reassembled, unmasked and decoded within the message-size bound (including `permessage-deflate`); a cheap first check sends every message it cannot positively read as plain text to the policy's managed signatures and custom rules within a full-check work budget (2 s/s per socket, 4 s/s per client, 25% of replica cores/s; see [body inspection](../body-inspection.md)), and matches are recorded in `managed_signatures` and `rule_results` with the `websocket_message_blocked` signal in Block or `websocket_message_would_block` in Observe.
Observe and Block both inspect client text messages (Observe records without closing); Off does not inspect them; binary messages are limited by size and rate only.
`protection_status` reports each application's effective WebSocket `mode` and `messages_checked`, and `simulate_rule_impact` test payloads can carry `websocket_message` to test the candidate WebSocket control (handshake allow and origin) and message check before a live change; the handshake's other request layers are not re-evaluated, so test those with a plain payload.
In Block a message is held until its check finishes before any of its bytes are delivered; a match closes the socket with close code 1008, an exhausted socket, client or replica check work window with 1008 (`inspection budget exceeded`, `inspection client budget exceeded` or `inspection replica budget exceeded`), an inspection-bound hit with 1009, an unavailable or erroring signature engine with 1011, and a held message that does not complete within 5 seconds or exceeds twice the message-size limit plus 4 KiB of held frame bytes with 1008, marking the access row blocked.
Observe records the same signals and unchecked counts without closing.
Message content is never recorded.
The `websocket_message` custom-rule field selects the message text, and scoped exceptions apply by handshake path and, for JSON messages, by `json.<field>` parameter name.
Operation and candidate changes reach `GET /api/sites` `protection_status` as `websocket:{mode,messages_checked}` (top level and per client scope; `mixed` when scopes differ), and `simulate_rule_impact` test payloads carrying `websocket_message` (optional `scheme` `http` or `https`, default `https`, a GET handshake and no `body` or `response`) evaluate the candidate handshake allow/origin control and message check with the decision those layers give live traffic; the handshake's other request layers are not re-evaluated, so test those with a plain payload.
Access rows carry `websocket` (`opened`, `close_reason`, `messages`, `bytes`, `outbound_bytes`, `duration_ms`, `full_checks`, `unchecked`, `binary_messages`, `matched_messages`) without message content.
These policy changes require the normal exact simulation receipt for agents.

Policy `spec.connection_limits` optionally accepts `{enabled:true,max_concurrent:100,max_per_client:10,max_duration_seconds:900,idle_timeout_seconds:60}`.
Omitted is disabled; maximum concurrent1–10000, client1–application cap, duration1–86400s, idle1–3600s.
Scope is application+selectedpolicy+replica, independently of shared rate counters.
Block enforces, Observe records, Off disables; full WAF bypass skips.
Active counts survive reload; configuration changes affect new requests.
Streaming timeouts after headers cut the stream with its original status; before headers timeout504, capacity429.
Live connection/time behavior is not reconstructed by offline simulation; inspect its warnings.
These policy changes require the normal exact simulation receipt for agents.

Policy `spec.deception_actions` optionally accepts `{divert_upstream,divert_seconds,tarpit_seconds,tarpit_max_concurrent,tarpit_max_per_client,decoy_bytes}` and arms the deception rule actions `divert`, `tarpit` and `decoy` inside that policy's rule groups.
`divert_upstream` is an absolute http or https URL without credentials (2048 bytes max); `divert_seconds` is 1–86400, `tarpit_seconds` 1–300, `tarpit_max_concurrent` 1–1024 (default 64), `tarpit_max_per_client` 1–64 (default 4), `decoy_bytes` 1–65536.
Saving a policy whose rules use a deception action without its matching knob is rejected (`divert` needs `divert_upstream` and `divert_seconds`, `tarpit` needs `tarpit_seconds`, `decoy` needs `decoy_bytes`); an all-zero or absent block disables every deception action.
Deception executes only under a block-mode policy, replaces the plain 403 a matching rule would produce, and runs after the hard deny stages, so network, signature and gateway denials keep precedence.
`divert` proxies the matched client to the configured upstream for the whole window and is sticky per client, site and policy: further requests from the same client keep landing on the divert target until the window expires, and a broken or unreachable divert upstream fails that client's request with 502 rather than ever falling back to the real application.
`tarpit` answers with a slowly dripping HTTP 200 for the configured duration; concurrent tarpits are capped per replica and per client, and past either cap the request degrades to an immediate plain block instead of holding another connection.
`decoy` answers with a generated HTTP 200 whose byte budget is capped by `decoy_bytes` and whose echoed copy of the probed path is truncated and HTML-escaped.
When several matched rules call for different deception actions, one executes per request: `divert` outranks `tarpit`, which outranks `decoy`.
A deception rule whose policy later lost its settings compiles to a plain `block`, and stacked composed policies take the first member's whole deception block without mixing fields.
Access logs carry the signals `deception_divert`, `deception_divert_active`, `deception_tarpit`, `deception_tarpit_capped` and `deception_decoy`, and the access response source is `divert`, `tarpit` or `decoy`; the simulation gate answers a matched deception rule with the `block` verdict because the deception answer is produced by the gateway, not the application.

Policy `spec.endpoint_rates` optionally accepts an ordered list of up to 32 path-pattern budget overrides: `[{"path_pattern":"/login","match":"prefix","requests_per_second":1,"burst":1,"scope":"per-client"}]`.
`match` is `prefix` (default) or `exact` and follows scoped-exclusion path semantics: the request path and the pattern are compared with dot segments removed and duplicate slashes merged (`/./login` reaches an override saved as `/login`), and paths are never case-folded or decoded twice; `scope` is `per-client` (default) or `site-wide`.
The first matching pattern wins, a request matching no override uses the policy's client and application defaults, and the client, application and matched-endpoint budgets all apply underneath each other, so an override can only tighten a budget.
`requests_per_second` is 1–100000; `burst` must be at least the sustained rate and at most 1000000.
Endpoint denials carry the `endpoint_rate` access-log signal, distinct from `client_rate` and `application_rate`; Observe records without refusing.
Endpoint counters join the flood limiter's bucket space (and the shared Redis/Dragonfly operation) under the same failure semantics.
Unknown keys in an override are rejected by name.
Offline simulation evaluates endpoint budgets against its own fresh limiter, proving the configuration without reading or spending live counters.
A tighten-only key saving a policy may turn flood protection on but not off, lower `requests_per_second`, `burst`, `site_requests_per_second` and `site_burst` but never raise them, and lower or append `endpoint_rates` overrides but never remove, reorder, alter or raise a stored one.
Lowered and appended budgets must stay at or above the tighten floors (`5` requests/s and burst `10` for the client budget, `50` requests/s and burst `100` for the application budget, `1` requests/s and burst `1` for a path-scoped endpoint override, or the client/application floor for a prefix pattern that normalizes to `/`).
Any other rate or flood change, including a below-floor lowering, is refused with code `tighten_only_refused`, the offending field path and the bound.
Policy `spec.deception` optionally accepts `{"traps":[{"method":"GET","path_pattern":"/.env","match":"prefix"}],"decoy_response":"not_found","decoy_content":"<html>..."}`: up to 32 trap rules (pattern at most 1024 bytes, `method` optional and canonical-uppercase, `match` `prefix` default or `exact`, same scoped-exclusion path semantics as endpoint overrides).
A matching request is answered by the gateway itself with the decoy — `not_found` (default, a standard 404), `ok` (an empty 200) or `content` (a static HTML page of 1–4096 bytes, sent as `text/html` with `Cache-Control: no-store`) — and never forwarded upstream; every hit records the `trap_path` access-log signal and contributes to client risk scoring.
The option is off unless the object carries traps, applies per client scope like the rest of the policy, and clients with WAF bypass never match traps.
Unknown keys at both nesting levels are rejected by name, and an explicitly empty trap list is the off state.

`deception.hidden_link` optionally accepts `{"routes":[{"path_pattern":"/docs/","match":"prefix"}]}` (off by default; an absent block or an empty route list leaves every response unchanged; at most 16 routes; pattern at most 1024 bytes; `match` `prefix` default or `exact`; a `prefix` pattern of `/` is refused because there is no all-pages choice and an `exact` `/` selects only the root page).
When enabled, Aegis appends one hidden link before the last `</body>` outside scripts, comments and templates on complete `text/html` `200` answers to `GET` requests whose path matches a route, in UTF-8 and within the policy's `managed_signatures.response_body_limit_bytes` (256 KiB default).
The link carries `hidden`, `aria-hidden="true"`, `tabindex="-1"` and `rel="nofollow"` with no inline script or style, points at a per-installation path derived from the installation key; Aegis does not serve an application `robots.txt` today, so no served crawler file changes.
Compressed answers are not unpacked and the request's `Accept-Encoding` is not changed; streams, partial answers, downloads, responses with `Cache-Control: no-transform`, responses carrying `Digest`, `Content-Digest`, `Repr-Digest`, `Content-MD5` or a signature header, non-UTF-8 bodies and pages without a certain closing body tag pass through unchanged.
On an injected page `Content-Length` is recomputed and a strong `ETag` becomes weak; conditional requests keep working.
Response inspection sees the application page before the link is added, and any error while adding it sends the original page.
A visit to the per-installation link is answered with the policy's decoy and records the `trap_path` signal (never blocking alone), while common link-preview and prefetch user agents are allow-listed and pass through; clients with a WAF bypass are untouched.
Stacked scopes union their route lists, deduplicated under the 16-route cap; unknown keys in `hidden_link` and its route entries are rejected by name.

`deception.honeypot_field` optionally accepts `{"routes":[{"path_pattern":"/contact","match":"exact"}]}` with the same off-by-default block, 16-route cap, 1,024-byte pattern limit, `prefix`/`exact` match modes and refusal of a `prefix` `/` as `hidden_link`.
When enabled, Aegis adds one hidden input to each complete, static, same-application `POST` form on complete UTF-8 `text/html` `200` answers to `GET` requests whose path matches a route, on web traffic profiles and within the policy's `managed_signatures.response_body_limit_bytes` (256 KiB default).
Forms stay unchanged when their method is not `POST` (including `method="dialog"`), their enctype is not the default, `application/x-www-form-urlencoded` or `multipart/form-data`, their action targets another host or a non-http(s) scheme, they carry sign-in or payment fields (a password input, a sign-in or payment autocomplete token, or a sign-in/payment field name or id), a file upload, a script, or template/SVG/MathML/`noscript` placement, have a submit control with `formaction`, `formmethod` or `formenctype`, are incomplete or nested, or already carry the installation's field name.
The field name is derived per installation from the installation key, looks ordinary and stays stable across replicas sharing the key; the input carries `hidden`, `aria-hidden="true"`, `tabindex="-1"` and `autocomplete="off"` with no inline script or style, and at most 16 fields are added per page.
On a `POST` submission with `application/x-www-form-urlencoded` or `multipart/form-data`, the named field is removed before forwarding; a non-empty value records the `honeypot_field` access-log signal and contributes to client risk scoring at `client_risk.weights.honeypot_field` (default 8) without blocking on its own.
Bodies of other requests pass through byte for byte, compressed or non-HTML answers are never unpacked, response inspection sees the application page before the field is added, `Content-Length` is recomputed and a strong `ETag` becomes weak; any uncertainty sends the original page.
Stacked scopes union their route lists, deduplicated under the 16-route cap; unknown keys in `honeypot_field` and its route entries are rejected by name.

`deception.robots_txt` optionally accepts `{"enabled":true,"refresh_seconds":3600}` (off by default; `refresh_seconds` 60–86400, default 3600) and makes the policy honor the application's own `robots.txt`: `robots.txt` is fetched under the configured upstream's base path through the guarded forwarding connection, cached per site (at most 256 sites, 32 `Disallow` and 32 `Allow` entries per file, 64 KiB file, no redirects) and refreshed on the interval. A 404/410 answer means no file; any other non-200 or fetch error keeps the last good rules and logs the status transition.
Only the `User-agent: *` group and ungrouped entries apply. Rule values are percent-decoded (request paths arrive decoded), wildcard entries and `/` are skipped, a trailing `$` matches exactly, and comments and empty values are ignored. `Disallow` paths become deception traps with the policy's decoy, and the most specific matching rule wins with an `Allow` winning a tie, so a longer `Allow` under a `Disallow` prefix exempts the path.
Every hit records the distinct `robots_ignored` access-log signal and contributes to client risk scoring at the `client_risk.weights.robots_ignored` weight (default 4).
Robots-derived traps merge with hand-picked traps under the 32-trap cap: hand-picked traps win, identical rules are deduplicated, entries beyond the remaining room are ignored, and enabling `robots_txt` with a full 32-trap hand-picked list is refused at save (`400`). Unknown keys in `robots_txt` are rejected by name. Stacked scopes enable it if any member enables it, with the shortest refresh interval.

The upstream probe can return public `certificate:{pem,sha256,subject,issuer,not_after,dns_names,ip_addresses,expected_name,can_trust}` metadata.
`dns_names` and `ip_addresses` contain the certificate's subject alternative names; `expected_name` is the TLS server name override or upstream URL hostname being checked, independently of the HTTP Host header.
These peer-supplied names are diagnostic data, not verified backend identity.
`can_trust` is offered for an unknown issuer only when hostname and validity checks pass; no private key or verification bypass is provided.
Import an independently verified CA when possible; pinning the shown server certificate requires updating the pin on rotation.

## Policy write and rollback payloads

- `POST /api/policies`, `PUT /api/policies/{id}`: create or replace a policy with a complete body: `spec` (the full policy specification), `applications` (the full assignment array — each entry is `{site_id, source_cidrs, priority}`; every application appears at most once per policy, at most 100 assignments, CIDR entries need `priority` 0–9999 with smaller values matching first, and an entry with no CIDRs is that application's default assignment), `revision` (the stored revision the write expects — ignored on POST, required on PUT; a stale,
  missing or zero revision on PUT returns 409 `policy changed; reload before saving`, an unknown id 404 `policy not found`), and optional `refresh_rules:true` or `refresh_rule_ids:[942100]` to refresh stored catalogue rule snapshots instead of keeping them frozen (at most 100 targeted IDs, each a positive catalogue rule ID), plus optional `rule_updates:[{rule_id, spec}]` carrying complete rule specifications inline (at most 100 entries, each rule named once with a positive id,
  a compiling specification and a `scope.site_id` equal to the stored rule's; the rule must also be selected in one of this policy's `spec.groups` and named by `refresh_rule_ids` or `refresh_rules:true`, otherwise the save returns 400 naming the rule; a canary submission refuses `rule_updates`).
  The save applies each inline rule change to the rule library first, with the same validation, evidence, tighten-only ownership, action and attached-entry rules, `rule_revisions` history and `rule.updated` audit as `PUT /api/rules/{id}` (the rule's standalone activation state is cleared as on a rule edit), then resolves the refreshed policy snapshot from the library in the same transaction, so one candidate and one simulation receipt cover promoting a policy-bound rule from observe to block.
  A spec read from `GET /api/policies`, `GET /api/policies/{id}`, MCP `get_policy` or MCP `list_policies` with `{"detail":"full"}` round-trips unchanged — each group's expanded `rules` array is accepted verbatim, `rule_ids` are derived from its `rule_id` entries, and the other entry content is read-only echo; see [workspace rule catalogues](../rule-feeds.md).
  Every save replaces the stored assignment set, bumps the revision by one, records the saved spec as a new history row, re-checks assignment composition (409) and audits `policy.saved`.
  POST creates a custom policy without a policy-count cap, and configuration import does not enforce one either.
  The response is `{id, revision, applications, protection_status, rollback_revision}`: `id` and the stored `revision`, the `applications` assignments stored, one `protection_status` entry (`{site_id, name, protection_status}`) per covered application reflecting the saved revision, and `rollback_revision` naming the prior revision `POST /api/policies/{id}/rollback` can return to (`null` on create or when there is no prior revision).
  When the save adds or changes a scoped exception whose rule another client scope on the same application leaves unexcluded, the response also carries `warnings`: one sentence per colliding application and client scope naming the rule IDs, the clients that scope covers and its lead policy, because policy selection sends those clients to that scope's composed binding without the exception.
  Each client scope compiles as one binding whose rule exclusions and scoped exclusions union across its enforcing policies, so a scope is named only when every member leaves the rule unexcluded; a policy in the saved policy's own client scope is never named. A scope whose clients are fully shadowed by a higher-precedence scope is not named either.
  Both routes require the MCP `enforce` scope, and MCP calls need the usual exact-candidate simulation receipt.
- `POST /api/policies/allow-private-network`: body `{site_id, network, policies:[{id, revision}]}` adds one local network (a private, loopback or link-local address or CIDR; anything else 400) to the CIDR allow list of one to eight policies assigned to that application, in one transaction, and audits `policy.private_network_allowed`; a policy changed since the offer returns 409 and a policy already covering the network is left unchanged.
  It requires the MCP `enforce` scope with a simulation receipt; see [private-address refusals](36-private-country-refusals.md).
- `GET /api/policies/{id}/history`: the 20 newest stored revisions for one policy — `{revision,spec,actor,at}`, newest first.
- `POST /api/policies/{id}/duplicate`: body `{revision}` copies one stored policy to a new custom policy named `<name> (copy)` with no applications, a revision-1 history row and a `policy.saved` audit entry; the source policy and its applications are unchanged.
  A missing or stale `revision` returns 409 `policy changed; reload before saving` and an unknown id returns 404 `policy not found`.
  The response is `{id, revision, name, applications}` with an empty `applications` array.
  Requires the MCP `enforce` scope with a simulation receipt; a tighten-only key is refused.
- `POST /api/policies/{id}/rollback`: body `{revision, target_revision}`.
  `revision` is the current stored revision (stale → 409 `policy changed; reload before rollback`); `target_revision` names the history snapshot to restore (absent → 404 `policy version not found`).
  The restored spec is re-validated, a community mitigation selection is pinned (`update_mode:"pinned"`) so a later feed sync cannot undo the deliberate rollback, the stored revision is bumped by one, a history row is recorded, assignment composition is re-checked (409) and `policy.rolled_back` is audited.
  Response: `{"rolled_back":true}`.
  Requires the MCP `enforce` scope with a simulation receipt.
- `DELETE /api/policies/{id}`: body `{revision}`; a missing policy or a stale revision returns 409 `policy changed or was removed; reload before deleting`.
  Deletion re-checks assignment composition and audits `policy.deleted`; the response is `{"deleted":true}`.

## Small named policy edits

`POST /api/policies/{id}/edits` changes one or more named fields of a stored policy without sending the whole policy back.
The body is `{revision, edit}` for one change or `{revision, edits}` for a list of 1–20 changes applied in order: send one form, never both. `revision` is the stored revision the edits are based on (a missing, zero or stale revision returns 409 `policy changed; reload before saving`; an unknown id returns 404 `policy not found`), and each edit names only its change. A list is applied together in one transaction under one revision and one simulation receipt; if any edit is refused, none is stored and a field in the list is named by its position such as `edits[1].value`:

- `add_scoped_exclusion` or `remove_scoped_exclusion` with `scoped_exclusion` (one entry in the same shape as `managed_signatures.scoped_exclusions`, including `rule_categories`; removal matches the stored scope of rule IDs, rule categories, path prefix, parameters and client CIDRs in any order and spelling, ignoring its expiry).
- `set_mode` with `mode` (`off`, `observe` or `block`) for the policy mode.
- `set_enforcement_mode` with `mode` (`off`, `observe` or `block`) moves the policy mode and, when the policy carries a managed signature set, the managed-signature mode together, so an application moves from Observe to Block for both in one edit.
- `set_signature_mode` with `mode` (`off`, `observe` or `block`) for the managed-signature mode only.
- `set_threshold` with `threshold` (`inbound_threshold` or `outbound_threshold`) and `value` (1–100) for the managed-signature anomaly thresholds.
- `set_paranoia_level` with `value` (1–4) for the managed-signature paranoia level.
- `set_body_limit` with `value` (4096–1048576 bytes) and/or `action` (`reject` or `process_partial`) for the inspected request body limit and its action.
- `set_flood_limits` with one or more of `requests_per_second` (1–100000), `burst` (at least `requests_per_second`, at most 1000000), `site_requests_per_second` (1–1000000) and `site_burst` (at least `site_requests_per_second`, at most 2000000); the resulting values are checked together.
- `set_detection_pack` with `enabled` (`true` or `false`) for the policy's detection pack switch.
- `add_rule` or `remove_rule` with `group` (the stored group name) and `rule_id` (a library rule ID).

Each edit rebuilds the stored spec and its unchanged application assignments inside one transaction and saves them through the same code as `PUT /api/policies/{id}`, so validation, assignment composition, permission checks, the MCP simulation receipt requirement, tighten-only classification and the `policy.saved` audit apply unchanged.
Fields the edit does not name keep their stored values.
The response is `{id, revision, changed}`, where `revision` is the newly stored revision and `changed` lists the top-level spec fields that differ from the prior revision — never the whole policy.
When an edit adds or changes a scoped exception whose rule another client scope on the same application leaves unexcluded, the response also carries `warnings` in the same shape as a policy save.
Requires the MCP `enforce` scope and a simulation receipt for MCP callers.

## Policy notice decisions

- `GET /api/policies`, `GET /api/policies/{id}` and MCP `list_policies` include `client_risk_zero_weights_notice`: true while the stored spec carries both `client_risk.weights.trap_path` and `client_risk.weights.canary_trip` at 0 and no operator choice has been recorded for that policy.
- `POST /api/policies/{id}/client-risk-zero-weights/keep-off`: body `{revision}`.
  Remembers that an operator chose to keep the zero trap-path and canary-trip weights: stores the per-policy choice, leaves the stored spec and revision unchanged, audits `policy.client_risk_zero_kept` and returns `{"kept_off":true}`.
  A stale revision returns 409 `policy changed; reload before saving`, a policy without both weights at zero returns 409, and an unknown id returns 404.
  Restoring defaults is the ordinary `PUT /api/policies/{id}` with `trap_path` 8 and `canary_trip` 100; that save records the choice as `restore_defaults` in the same transaction and produces the usual revision, history row and `policy.saved` audit.
  This route is administrator-session only.


## Policy canaries

A policy edit can be applied in Observe first: `POST /api/policies/{id}/canary` stores the edited spec as the policy's next revision with a window (body: the same `spec`/`applications`/`revision` payload as a save, plus `canary_window_minutes` — default 15, maximum 1440 — `auto_promote`, default false, `rollback_multiple` — default 3, greater than 1 and at most 100 — and `rollback_watch_minutes` — default 30, 1–1440).
The response carries `{policy_id, pending_revision, window, auto_promote, rollback_multiple, rollback_watch_minutes}`.
The active spec is untouched, so **no response changes during the window**: the gateway keeps answering with the prior revision while it evaluates the pending revision's managed-signature decision and its policy-rules decision (the policy's own rule groups, compiled per application as the binding compiles them and evaluated purely on the same request facts) on the same requests and records where they differ as `would_change` samples (blocked-vs-allowed and the matched rule IDs) under the dimension that differed, `managed_signatures` or `policy_rules`.
Flood, bot and network decisions are not re-evaluated in the shadow — they consume shared state — so the managed-signature dimension covers scoped exclusions, thresholds, waivers and the managed configuration.
A stacked scope is not compared in the policy-rules dimension — the active decision is the composed union, which one policy's pending revision does not predict — so rule samples are recorded only while the canary's policy is the sole contributor to the selected binding; a pending revision whose rules cannot compile keeps the canary open and records no rule samples.
Dual evaluation stays within the managed-inspection budget: each canaried request runs at most one additional managed inspection (the same bounded body read, on the buffered prefix), the pending revision's shadow shares the active policy's compiled engine when its managed configuration matches and compiles its own on first use otherwise, it degrades to no sample when the inspection slots are busy or the shadow's engine is unavailable, and it adds no work once the canary promotes or cancels.
Only one canary can be open per policy (409 otherwise); a cancelled canary leaves its pending revision in the history as a recorded dead end, and the next canary continues past it.

- `GET /api/policies/{id}/canary`: the grouped summary — `{prior_revision, pending_revision, status, started_at, window_end, auto_promote, rollback_multiple, rollback_watch_minutes, rollback_baseline, rollback_baseline_error, rollback, compared, would_change, would_block_more, would_allow_more, policy_rules_compared, policy_rules_would_change, policy_rules_would_block_more, policy_rules_would_allow_more, comparison, comparison_reason, samples}`.
  `samples` lists at most 20 recent differences (`{at, dimension, method, path, current_blocked, canary_blocked, current_rule_ids, canary_rule_ids}`), never request bodies.
  Stored samples are capped at 200 per canary.
  The top-level counters are the managed-signature dimension and the `policy_rules_*` counters are the policy-rules dimension.
  While the canary is open, `comparison` is `active` while the shadow can compare, or `inactive` with `comparison_reason` naming the silent side — `active_revision_inspects_nothing` (the active revision carries no managed signatures, so the shadow never runs) or `pending_revision_inspects_nothing` (the pending revision carries none, so no sample is recorded); a zero summary while inactive is not a clean result.
  `rollback_baseline` is `ready`, `pending` or `unavailable` with `rollback_baseline_error`; a `rolled_back` canary carries `rollback` with `{trigger, multiple, prior_revision, pending_revision, restored_revision, restored, routes}`, each route `{site_id, route, baseline_rate, current_rate, baseline_requests, current_requests, baseline_errors, errors}`.
  A sample batch the recorder could not store is logged and lost, so the counters are a lower bound.
- `POST /api/policies/{id}/canary/promote`: the explicit, audited promotion.
  The pending revision becomes the active spec verbatim (the stored revision moves to the pending number), the canary closes as `promoted`, and `policy.canary_promoted` is audited.
  A policy changed underneath the canary returns 409.
- `POST /api/policies/{id}/canary/cancel`: drop the canary without applying it; `policy.canary_cancelled` is audited.
- With `auto_promote`, the background refresh loop promotes at window end (audited as `policy.canary_auto_promoted`); an early automatic promotion is refused.
  Without it, nothing promotes without the explicit step.
- **Automatic rollback trigger.** Starting a canary captures, for each application assigned to the policy, its baseline routes — the path classes with at least 20 requests in the hour before the canary started, up to the 50 busiest per application — with their baseline 403 and 5xx counts.
  While the canary is open, and for `rollback_watch_minutes` after its promotion, the background loop compares those routes' 403 and 5xx rates over the latest five minutes with their baseline rates: a baseline route with at least 5 current requests whose 403 rate or 5xx rate is strictly greater than `rollback_multiple` times its baseline rate (any error where the baseline had none) rolls the edit back with no operator action.
  The canary closes as `rolled_back` (`decided_by: "auto"`), a promoted edit that is still the active revision is restored to the prior revision exactly — the stored spec is the prior revision's spec byte for byte and the stored revision returns to the prior revision number,
  the reverted pending revision row leaves the history, and a later canary numbers past every recorded canary row so the number is not reused — and `policy.canary_rolled_back` is audited with a structured `detail`: the trigger (`403_rate` or `5xx_rate`), the multiple, the offending routes with baseline and current rates and counts, and the prior, pending and restored revision IDs.
  A newer save after promotion is never overwritten: the canary still closes as `rolled_back` and the detail names `restored: false` and the revision the policy now stands at.
  The rollback is visible in the change feed (`GET /api/changes`, `get_changes`) as a `config` change attributed to the policy's applications, and in `GET /api/policies/{id}/canary` through `status` and `rollback`.
  A policy assigned to no application has no baseline routes; a baseline query that failed is recorded in `rollback_baseline_error` with `rollback_baseline: "unavailable"`, and the trigger cannot evaluate until the canary closes.

Starting a canary audits `policy.canary_started`.
All four routes require the MCP `enforce` scope; MCP mutation calls follow the usual simulation-receipt rules.
