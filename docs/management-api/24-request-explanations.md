## Request decision explanation

`POST /api/request-explanations` answers whether a request would be allowed, blocked, challenged or unroutable under the **present configuration**, without proposing a change.
MCP exposes the same call as `explain_request` with an `input` object; `management_operation` reaches the route directly; the required MCP scope is `evidence`.
Permission and application scope limits match `GET /api/access-logs/{id}` / `get_request_details`: a key or scoped administrator can explain only applications in its scope and recorded requests belonging to them.

The body is exactly one of:

- `{"id": <access log id>}` for a recorded request.
  The recorded method, host, client address and still-retained facts are re-evaluated against the current snapshot; anything the retained evidence cannot provide is named unknown.
- `{"request": {"site_id" or "host", "method", "path", "client_ip", "headers", "body", "identity"}}` for a described request.
  `method` defaults to `GET`, `path` to `/`, `client_ip` to `198.51.100.1`; `site_id` or `host` names the application.
  Bodies are capped at 64 KiB, headers at 32, paths at 2048 bytes.
  `identity` uses the same synthetic `{subject, username?, email?, groups?}` shape as simulation test payloads.

The response carries `decision` (`allow`, `block`, `challenge` or `unroutable`), the deciding `layer` and `status`, the `application` and selected `policy`, `rule_ids` with a `rules` array holding each rule's name, layer, action, result and matched request part (`field`, optional `key` and operator), the `score` and `threshold` when the layer scores (managed-signature anomaly score or bot suspicion), `layers` with each evaluated layer's outcome, and `unknowns` naming parts that cannot be known offline —
for example `rate_limit_state`, `bot_rate_state`, `bot_clearance`, `verified_crawler`, `client_risk_state`, `connection_limits`, `response_inspection`, `application_access_identity`, `managed_signatures`, `custom_rule_facts`, `temporary_block` and `trap_route`.
When an application has an active temporary block that matches the request, the deciding layer is `temporary_block` with status 403; a path condition the evidence cannot decide is reported as an unknown instead.
An active emergency rule that matches a blocking entry answers with the `emergency_rule` layer and status 403, and its rule id appears in `rule_ids`.
An optional API contract enforcement refusal answers with the `api_contract` layer and status 403; a recorded request under enforcement reports that layer unknown because the full request body is not retained.
Recorded evaluations also return `recorded_request_id`.
A matched observation below the blocking threshold is reported with its layer outcome and score.
Every blocking layer names its matched request field in `matched` (and top-level `matched`), and a block from managed signatures, a custom rule or an emergency rule names the matched rule id with its own matched field, so the deciding policy, rule and request location are always filled in.
A rate-limit block names the part its budget was keyed on — `client_ip` for the client budget, `path` for an endpoint override, `host` for the site-wide application budget, `client_fingerprint` for the fingerprint budget — and an outage denial names none.
When managed signatures block and the matched rules and locations allow it, the answer adds `suggested_exception`: `{rule_ids, path_prefix?, parameters?}` in the exact scoped-exclusion input shape, naming the matched exception-eligible detection rules, the request path and the matched argument names (never values).
The object can be passed unchanged as `edit_policy`'s `add_scoped_exclusion` `scoped_exclusion`, then simulated as usual; only rule ids in the accepted detection bands and at most 20 rules and 16 parameters are suggested, and a request whose matches cannot be covered that way carries none.
For a recorded request id, `suggested_exception` is built from the blocking managed result stored in the log row and the retained path and match targets, so it still appears when the full request content is no longer available; a row whose retained path was marked `rewritten` (a NUL byte stripped or an invalid UTF-8 byte replaced before storage) or whose stored path class carries the replacement rune the classifier writes for such a byte takes its prefix from the class instead of the retained path, and the suggestion is omitted unless the stored result ran in block mode.
When the request path is not captured as the request spelled it, `path_prefix` comes from the row's stored path class and ends at its first bucketed, rewritten or unreadable segment, in the spelling a saved exclusion matches with (dot segments resolved and repeated slashes merged), so a request to `/api/items/42` suggests `/api/items/` and one to `/x/../42` carries no suggestion.
The suggestion is only ever offered with a path prefix that stays narrower than the whole application: when the recorded path class names no literal leading segment or is the overflow bucket, when it is at or within a few bytes of its stored length limit, or when the path resolves to `/` without the request being the root path, the suggestion is omitted rather than naming the parameters alone or every path.
The call is read-only and has no request-path side effects: nothing is sent to the upstream application, no access row or request sample is stored, no metrics or counters are incremented, and live rate, bot, client-risk and connection state is neither consumed nor changed; those live-state inputs are reported as unknown instead.
Shared layer evaluators decide the answer, so the same layers, rule ids and matched parts appear here and in live traffic logs.
Each `simulate_rule_impact` test payload result (simulation assuming an isolated synthetic rate state) returns the same `explanation` object alongside its `outcome` and `rule_ids`.
A test payload carrying `websocket_message` evaluates one client-to-server WebSocket text message: the `explanation` reports the `websocket` handshake layer, the `websocket_message` check layer (mode `off`, `observe` or `block` and whether the message matched or was read as plain text by the cheap first check), and the `managed_signatures` and `custom_rule` results.
It reports the decision of the WebSocket control and message check only; the handshake's other request layers (temporary blocks, network protection, bot policy, custom rules on the handshake, method policy, API contract, managed request inspection, client risk) are not re-evaluated, so test those with a plain request payload. An `Origin` header is compared with the payload's `scheme` (`http` or `https`, default `https`) for the same-origin rule, or with an `allowed_origins` entry.
Recorded requests whose retained evidence is incomplete (for example no captured path or headers) answer with the unknown layer or unknown parts rather than guessing.
Paths under the gateway's challenge endpoint prefix (`/.aegis/challenge`) are evaluated like any other request path by the explanation, while live traffic answers those paths at the challenge endpoint itself.
