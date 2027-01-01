# Inspection bounds, exclusions and security telemetry

## Sensitivity and selection

In the policy editor, choose an original or curated managed set, start in Observe, then use the 1–5 **Sensitivity** slider. Standard preserves paranoia 1, inbound 5 and outbound 4. Advanced edits switch the label to Custom when no preset matches; selecting a preset overwrites those three fields only. Modes, response inspection, body limits and exclusions are independent. Aggressive and Maximum explicitly warn about legitimate traffic being blocked. See the [full preset table and curated-set workflow](managed-signatures.md#sensitivity-and-curated-sets).

A curated set removes unselected detection rules through Coraza's existing removal directives while retaining scoring and enforcement helpers. Sparse sets may never reach full-bundle anomaly thresholds; tune in Observe and test legitimate traffic before enforcing. Sensitivity does not shrink the compiled corpus and is not a latency guarantee. Source/version/digest and selected IDs stay frozen; upstream review creates another artifact rather than changing published policies.

## Request-body inspection

Body inspection uses bounded prefixes, not an unbounded `io.ReadAll` of visitor data. Custom JSON fact extraction reads at most 64 KiB + one sentinel byte, bounds nesting and token counts, and replays consumed bytes upstream. Managed signatures inspect 4 KiB–1 MiB per policy with 64 concurrent reservations per replica; while waiting for request-body bytes, one connection may hold at most 16 and one client address at most 32 of them, and a connection from a trusted proxy with a reliable client address is counted by client address only. Block defaults to rejecting oversized request bodies (413); an explicit **Inspect prefix and forward full body** action permits larger requests while leaving the tail uninspected. Parser errors and matched rules can still reject truncated JSON/multipart bodies. Observe forwards oversized requests with capped metadata. Saturated enforcing inspection returns 503; Observe marks busy and allows.

Response inspection is optional and off by default. It has separate Off/Observe/Block, outbound threshold, 4 KiB–1 MiB body limit (default 256 KiB) and reject/partial action controls. Web profiles buffer eligible text bodies before forwarding; matching or oversized rejecting responses return a generic 502 without forwarding upstream headers/body. SSE/streaming profiles forward immediately and inspect bounded overlapping windows after delivery. Block can terminate future output, often retaining the original status 200; it cannot retract sent bytes. WebSocket frames, binary gRPC and unsupported types have no body inspection; client WebSocket text messages use the WebSocket control described in [body inspection](body-inspection.md#websocket-connection-control). The five-second buffered-body deadline does not apply to streams. Request-only reservations release after prefix forwarding; buffered responses release after the prefix is consumed/closed. Streaming responses release the original request transaction after headers and reserve a slot only during each window check. [Full behavior and API fields](body-inspection.md).

A bounded prefix is buffered before forwarding so Block can decide before sending attack bytes upstream. Streaming data upstream while deciding whether to block would already expose the upstream. Uninspected data is never described as fully inspected. Evidence uses a bounded tap while the upstream reads, not a separate read-ahead operation. Configuring a larger body limit increases concurrent memory requirements; these bounds do not cap all HTTP/TLS/Coraza/process memory.

## False-positive tuning

Policy **Signature protection → Signature exceptions** supports global rule-ID exclusions and guided scoped exceptions. Choose rules, then enter path, parameter and/or client conditions. **Edit scoped exclusions as JSON** provides the equivalent advanced representation. Settings persist through the dashboard/API in PostgreSQL; no configuration files need editing. For example:

```json
[
  {
    "rule_ids": [942100],
    "path_prefix": "/search",
    "parameters": ["q"],
    "client_cidrs": ["192.168.10.0/24"]
  }
]
```

This exempts argument `q` from rule 942100 only when both the path prefix and verified source range match. Other arguments, rules and paths still apply. Omitting parameters exempts those entire rules within the selected path/client scope. Parameter-only exceptions apply across paths. Client predicates cannot use an unreliable forwarded identity. Scopes are literal prefixes/CIDRs/argument names, not administrator-provided SecLang; path prefixes compare the request path with dot segments removed and duplicate slashes merged, so `/./search` is exempted by a `/search` scope. Up to 32 entries, 20 IDs and 16 parameters/client CIDRs each; rule IDs must exist in the selected set and be pack detection IDs 600000–609999, request detection IDs 910000–948999 or response detection IDs 950000–958999. Response exclusions support path/client scopes, not request-parameter scopes. Scoring/control IDs cannot be conditionally excluded. Parameter names refer to Coraza ARGS (query/form and the corresponding parsed JSON argument names), not arbitrary HTTP headers or raw-body byte offsets. A parameter name applies to the argument as the request spelled it: the engine also files query, urlencoded and multipart arguments under the name a PHP application folds them to (leading spaces dropped, spaces, dots and an unclosed bracket turned into underscores, the name ending at the first NUL), and a request that carries an argument whose spelling folds to an excluded parameter's name is inspected without that parameter's exclusion, so the folded spelling keeps being inspected instead of being exempted.

Exceptions do not prove that a request is safe. Investigate allowed and blocked traffic, replay both attack and benign retained facts for custom rules, and use Observe before broadening exclusions.

## Application presets

Some applications send legitimate traffic that core rules always match — most notably WordPress block-editor saves, whose block delimiter comments (`<!-- wp:paragraph -->`) CRS rule 941180 flags. Instead of hand-building exclusions or weakening XSS coverage policy-wide, select an **opt-in application preset** in the policy editor (Signature protection → Application presets) or through `managed_signatures.application_presets` in the policy API. `GET /api/application-presets` lists the available catalogue for dashboards and agents.

Available presets:

- **WordPress** — exempts CRS rule 941180 on the `json.content`, `json.excerpt` and `json.title` arguments of requests to `/wp-json/wp/v2/` (parsed JSON arguments) and the `content`, `excerpt` and `post_title` form arguments of `/wp-admin/post.php`, so block-editor saves pass under the Baseline policy. The rule still fires on every other path, argument and application: the same markers in a non-editor location are still detected, and the preset is not a general HTML-comment bypass.

Presets expand to ordinary scoped exclusions at engine-compile time and compose with your own exceptions (stacked policies union their preset selections). Only rule ids present in the selected signature set are excluded, so curated sets that drop the rule never see the exemption. Presets are opt-in and per-policy; nothing changes until you select one. The catalogue ships as data alongside the rule feed (one JSON file per application under `rules/application-presets/`), so presets for further applications (for example Nextcloud or Drupal) can be added without per-application code changes. Prefer a preset over excluding 941180 for the whole policy, which would weaken XSS coverage for every assigned application.

## Structured events and privacy

Application diagnostics and security events use JSON on stdout. The bounded background access-log worker emits security metadata after the traffic decision, before attempting the PostgreSQL batch write. A failed database write therefore does not suppress an otherwise queued stdout event. Slow logging can fill/drop the bounded queue; it does not wait in forwarding. Events are best-effort, not a guaranteed SIEM delivery stream.

Security events use `event` values `waf_block`, `waf_observe`, or `waf_allow` (explicit full WAF bypass). Versioned fields include `schema_version`, UTC `timestamp`, `client_ip`, `rule_triggered`, nullable `matched_payload`, and `action`, plus site/policy/revision, status, legacy custom `rule_ids`, CRS `signature_ids`, signals, and network decision. Request events also carry the normalized `path_class` by default (no query string; dynamic segments replaced, though static segments can still hold personal data) and an optional bounded, control-character-escaped `user_agent` only when `SECURITY_EVENT_USER_AGENT=true`. See the [event contract and collection guide](logging.md). No raw matched payload, authorization/cookie headers, key or body is included by default. Unmatched allowed requests produce `http_access` records with the same metadata; committed administrative audits produce `admin_audit` records.

Metadata stdout logging is always enabled. In **Traffic → Capture settings**, administrators can explicitly include retained redacted request samples with `security_samples`. The legacy `security_events_disabled` API field no longer suppresses metadata, but existing true values continue to suppress sample export until capture settings are changed. Samples require the existing opt-in sampling policy and field allowlists; only sampled retained facts are emitted, capped at 2 KiB. `request_sample` is context, not a guaranteed exact matched string. Truncation can leave a JSON-looking string incomplete. Redaction is best-effort; stdout collectors and agents may export personal data outside PostgreSQL retention controls. Audit events contain operation metadata, never sample values or credentials.

## Regression checks

The attack matrix includes SQL injection, XSS, traversal, encoding variants and benign controls through Coraza/CRS. Separate tests verify scoped exclusions, tiny transport chunk boundaries, bounded read-ahead, exact body replay, reservation release and telemetry privacy. A prompt-injection case exercises an explicitly configured native literal rule only: CRS is not a general semantic prompt-injection detector.

Go fuzzing checks JSON fact extraction, read bounds, malformed input and exact body preservation. Seed cases run with ordinary `go test`; CI additionally runs 20 seconds with two fuzz workers. Pull requests and branch pushes run the security workflow. Main pushes, nightly builds and manual image builds must pass this reusable workflow before the image publication job starts. Detection tests and fuzzing reduce regressions; they do not establish complete attack coverage or absence of bypasses.
