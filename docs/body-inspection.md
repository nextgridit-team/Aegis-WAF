# Request and response body inspection

Configure **Policies → Edit → Signature protection → Body and response inspection**. Settings are versioned in PostgreSQL with the policy and propagate through the normal snapshot refresh. There are no site configuration files to edit.

## Request inspection

| Setting                              | Default                                                     | Behavior                                                                                                                                                      |
| ------------------------------------ | ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Inspected body limit                 | 64 KiB for custom policies; 1 MiB for the included baseline | Configurable 4 KiB–1 MiB. Bodies exactly at the limit are accepted if no other rule rejects them.                                                             |
| Body argument limit                  | 1000                                                        | Configurable 1–10000 values. JSON bodies count leaf values, form bodies count parameters, and multipart bodies count every part (fields and file parts together); a body past the limit is rejected in Block after a streaming part count. |
| Oversized request action             | Reject                                                      | In Block, return 413 without forwarding an oversized body.                                                                                                    |
| Inspect prefix and forward full body | Explicit alternative                                        | Inspect only the prefix, preserve the full original body upstream, and record `inspection: partial`. Header/query and prefix signature matches still enforce. |

Observe permits oversized bodies and marks partial inspection regardless of the configured oversize action. Request transport errors remain errors. An incomplete JSON or multipart prefix can fail structured parsing and be rejected in Block even with the partial action. This option is not a guarantee that every large upload is accepted. Tune the body limit for the application, test its actual upload format, and inspect recorded failures before enforcing.

Engine setup rules reject a small class of requests themselves: every rule the bundled engine configuration denies with is enforced — an argument count past the limit (rule 200005 for bodies, 200004 for query strings), an unparseable structured body (200002), multipart strictness failures (200003), and the remaining setup denials of the configuration, covering request and part header shapes and the declared character sets. Multipart bodies are capped at the policy's argument limit in parts: the parts are counted in a streaming pass before the engine parses the body, so a body past the cap is rejected in Block without materialising its per-part collections and, in Observe, is forwarded unparsed with `inspection: multipart_limit` and the same recorded denial. These denials used to be invisible in the access row; they now record the rule ID under `managed_signatures.rule_ids`, the `request_body_parse_error` signal and a short `request_body_error` reason such as `argument limit 1000 exceeded` — never request values. They cannot be silenced with scoped rule exclusions: tune the argument limit or the body limit instead.

Known oversized requests in rejecting Block mode can be rejected from Content-Length without reading the body. Otherwise, the connector reads at most the configured limit plus one sentinel byte before its decision, including chunked requests. Every consumed byte is replayed on an allowed request. The tail of a partial request is **not inspected**; this is an explicit protection tradeoff.

## Optional response inspection

Response inspection is **Off by default**, including existing policies and the included baseline. Enabling it compiles the bundled CRS response rules as well as request rules. These detect known disclosure patterns such as database errors; they are not a general data-loss prevention system.

| Setting                                  | Default              | Behavior                                                                                                                |
| ---------------------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Response inspection mode                 | Off                  | Off streams normally. Observe records matches and forwards. Block withholds matching buffered responses; streaming matches stop future output.                        |
| CRS outbound anomaly threshold           | 4                    | Configurable 1–100, independent of the inbound threshold.                                                               |
| Response inspection limit                | 256 KiB              | Configurable 4 KiB–1 MiB.                                                                                               |
| Oversized response action                | Reject               | In response Block, return a generic 502 for an oversized eligible response.                                             |
| Inspect prefix and forward full response | Explicit alternative | Inspect the bounded prefix, forward the original full response if permitted, and record `response_inspection: partial`. |

Policy Observe or signature Observe caps response Block at Observe. Policy/signature Off disables it. Response errors are represented as WAF-sourced 502 responses; the original upstream body and headers are withheld on rejection. Response inspection cannot undo a request that has already reached its upstream.

Eligible media types are `text/plain`, `text/html`, `text/xml`, `application/json`, `application/xml` and `application/xhtml+xml`. MIME parameters such as charset are allowed. Binary/other types record `skipped_content_type`; SSE uses the bounded streaming windows described below; protocol upgrades record `skipped_upgrade`. HEAD, 204, 304 and empty-body responses record `no_body`. Response header rules run before these body exemptions. Correct upstream Content-Type is required; unsupported types are not body-inspected.

Aegis requests identity encoding upstream when response inspection is enabled. If the upstream still returns encoded eligible content, response Block returns 502 and Observe forwards it with `unsupported_encoding`. It does not decompress arbitrary upstream encodings into unbounded memory.

The response-side argument limit of the bundled engine configuration is enforced like the request-side limits: a parsed response whose values past the limit are dropped records the rule ID and `response_inspection: argument_limit`, and response Block returns 502.

Eligible responses are buffered to EOF or the limit plus one byte **before client headers/body are sent**, allowing a blocking decision. This adds time to first byte and makes response inspection inappropriate for arbitrary text streams. A five-second read deadline cancels stalled eligible bodies and returns 502 in either mode; transport/read failures cannot be treated as clean responses. SSE/explicit streaming profiles and WebSockets bypass buffering before this timer starts. Partial responses stream their remaining bytes after inspection.

## Bounds and lifecycle

There are 64 shared inspection reservations per replica. Request-only transactions close after inspection; their replay prefix releases its reservation when consumed or closed. Response-enabled transactions carry request state into the response phases and hold a reservation until the response prefix is forwarded/closed. Streaming responses release the request transaction after headers and reserve a slot only during each window check; idle streams and WebSockets do not retain an inspection slot. Early errors, redirects and cancellation also release reservations.

Memory includes bounded connector prefixes and Coraza's own bounded buffers/collections. A body limit is not a total process-memory limit. A multipart body is capped at the policy's argument limit in parts and counted before parsing, so a sub-1 MiB body with 12,000 small parts stays under 32 MiB of request allocation (measured about 3 MiB in Block and 6 MiB in Observe; `internal/app/multipart_limit_test.go`) instead of building tens of MiB of per-part collections. Enabling response inspection increases memory residency and can reduce available inspection concurrency while upstreams are responding. There is no disk body spooling or new persistent volume. Compiled managed engines are bounded per replica by the engine memory budget (`MANAGED_ENGINE_MEMORY`, default 4 GiB, range 64 MiB–64 GiB), evicting least-recently-used engines and recompiling on demand.

## Investigation and exclusions

Request details and access logs contain separate request/response inspection statuses, effective response mode and detected CRS IDs. Signature inventory labels response rules as optional. Global rule exclusions can select response rules; path/client scoped response exclusions are supported, but request-parameter exclusions do not apply to response bodies. Raw response bodies are not saved as evidence or exposed in normal logs.

Existing custom-rule replay uses retained request facts and does not replay response CRS rules. Updating to this build does not silently enable response inspection or change existing oversized-request actions. Disable response inspection before rolling back to a build that does not support it.

The implementation uses the established Coraza transaction phases and [body-limit directives](https://www.coraza.io/docs/seclang/directives/); Aegis applies its own bounded read/replay and error handling around those phases.

## Endpoint profiles

Choose **Applications → Add/Edit → Endpoint type**. This is a host setting; the assigned policy still controls CRS, body ceilings, rates, network rules and exclusions. The profile is not authentication or automatic API-schema validation. Policies own accepted methods, inspection windows and connection safeguards; the host owns routing, endpoint type and upstream TLS.

| Profile                               | Bot handling                                                                                | Response handling when inspection is enabled                          |
| ------------------------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| **Website** (`web`, default)          | Browser-header signals and optional selective CAPTCHA                                       | Eligible bounded bodies inspected before delivery                     |
| **API** (`api`)                       | No browser-header mismatch signal or CAPTCHA; high suspicion blocks with JSON in Block mode | Eligible bounded bodies inspected before delivery                     |
| **SSE / streaming API** (`streaming`) | Same machine-client bot handling as API                                                     | Immediate flushing with bounded overlapping inspection after delivery |

API/SSE gateway denials and upstream-connect/response-inspection failures use JSON error codes with the original HTTP status. They issue no challenge cookies and do not accept browser-clearance bypasses; reserved challenge URLs return 404. Observe records suspicion without blocking. Scanner, headless, optional empty-User-Agent, path and frequency signals remain enabled according to the policy. Explicit CIDR/exemption rules still apply.

CRS request parsing remains content-type based for all profiles, including JSON bodies. API does not require JSON for every request: uploads and other supported formats retain the selected policy's bounds. Upstream status/body/content-type and CORS behavior are preserved; selecting API does not create API keys or make an unauthenticated upstream private. Mixed websites/API paths should use separate applications when different profiles are required; per-path profile overrides are not implemented.

**Request content-type allowlist.** CRS rule 920420 rejects request content types outside its default families (form, multipart, JSON, XML), which blocks common API media types such as `application/x-ndjson`, `application/octet-stream` and `application/grpc-web+proto`. The policy option `managed_signatures.allowed_content_types` (up to 16 lowercase `type/subtype` tokens, no parameters) widens that list. Entries extend the built-in families — they never remove form, JSON or XML support — and an explicitly configured list replaces the profile defaults. On `api` and `streaming` endpoints the defaults already include `application/x-ndjson`, `application/octet-stream` and `application/csp-report` without operator configuration. Allowed types outside the parsed families are forwarded as raw bytes: the body is never decoded into arguments, so the UTF-8 (920250), byte-range (920270) and header-injection (921150) rules cannot fire on non-text bodies, and phase 2 checks keep running on the query string, path and headers. Structured types (JSON, XML, forms) keep full body inspection, and standard XML media types are parsed and inspected as described next. Unknown content types stay rejected by 920420, and excluding that rule still drops the content-type restriction for every type, so prefer the allowlist.

**What browsers send on their own.** Browsers send Content-Security-Policy reports as `application/csp-report`, and `navigator.sendBeacon` sends a string as `text/plain`, whatever the string holds. With `managed_signatures.text_media_types` on (default), both are accepted on every profile (#286):

- A CSP report is parsed and inspected as JSON.
- A `text/plain` body that is a complete JSON object or array is parsed and inspected as JSON.
- A `text/plain` body with one complete JSON object or array per line, such as the envelope of an error-tracking SDK, is inspected as one JSON array of its lines (#304). Fields are named by position, as in `json.2.message`, blank lines do not count, and the limits on values, nesting and body size apply to all lines together. The application receives the body unchanged.
- Other text is inspected as one argument, `text_document`, and, when it contains a `=`, also as form fields, both split at `&` and with one field per line.
- A `text/plain` body is refused (HTTP 403, rule 200100) when it looks like another format: markup, incomplete JSON, JSON lines mixed with anything else, a JSON string, multipart, control characters, invalid UTF-8, or JSON and character-reference escapes (`\u`, `\x`, `&#`). A broken percent escape or too many fields is refused as an unparseable body.
- A cross-site `text/plain` body is refused by the same rule. Browsers send this type to other sites without a CORS preflight, so an application that reads JSON under any media type would otherwise be open to cross-site request forgery. `Sec-Fetch-Site` decides, or `Origin` compared with the host when it is missing. A collector that receives beacons from other sites needs `text/plain` in `allowed_content_types`.

An explicit `allowed_content_types` list is final: these rules do not apply with one, and a type on that list is forwarded without decoding. The `api` and `streaming` profiles keep forwarding `application/csp-report` that way.

**Standard XML media types.** CRS's own defaults cover `text/xml`, `application/xml` and `application/soap+xml` but not the RFC 6838 `+xml` structured-syntax suffix (`image/svg+xml`, `application/rss+xml`, `application/atom+xml`, `application/xhtml+xml`, …) or property lists (`application/x-plist`): those were refused by 920420 and, when allowed, fell into the urlencoded body processor where the raw markup itself scored as XSS (#165). With `managed_signatures.xml_media_types` on (default), all standard XML media types are accepted and parsed by the engine's XML body processor, so CRS inspects element content and attribute values instead of the raw markup: an SVG icon, an RSS 2.0 feed, an Atom feed, an XHTML page, a MathML equation or a property list passes, while a script element, an event-handler attribute or injected image markup inside the same documents still blocks. Namespace declarations (`xmlns`, `xmlns:*`) are bindings rather than attribute values — the XPath data model excludes them from the attribute axis — so they are not inspected as attribute content (a mandatory namespace URI such as `http://www.w3.org/1999/xhtml` contains the token `xhtml` that rule 941130 matches); prefixed data attributes (`xlink:href`, …) are inspected. Element text qualifies for prose confirmation like a request argument. The joined element text of each element as a DOM reader concatenates it — every descendant text run, comments and processing instructions skipped — is inspected as element content as well when its runs meet without white space; when a body the limit cut ends before the root element closes, the top-level element's join is kept from the runs read so far. Malformed XML fails closed as an unparseable body (HTTP 400), and an RSS `link` element with text content parses: the engine reader does not apply the stock reader's HTML auto-close list, which rejects balanced XML such as standard RSS 2.0. Set `xml_media_types` to `off` to restore the previous behavior for a policy.

## Visitor block responses

Every public response carries an `X-Request-ID` header whose value equals the access-log row's `request_id` for that request — allowed, denied and gateway-error responses alike. The ID is assigned before any enforcement decision, so a visitor who quotes it (or support who searches the access log for it) resolves the exact request without evidence capture. Upstreams cannot override the header; the gateway strips any `X-Request-ID` an upstream returns so the correlation value always identifies the WAF request.

Website visitors denied by network access, managed signatures, gateway protection, policy rules, method allowlists, connection limits or upstream failures receive a small self-contained HTML page instead of a bare status line. The page preserves the original HTTP status, is served with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and carries no security detail beyond a coarse status heading — no matched rule IDs, policy names, client address or upstream error text. The correlation ID is the only diagnostic value shown.

Each application can optionally set three plain-text lines on the block page under **Applications → Add/Edit → Advanced settings**: `block_title` (replaces the status heading, up to 80 bytes), `block_contact` (up to 200 bytes) and `block_reference` (up to 80 bytes). Values are length-capped and control characters are rejected at save time; the page HTML-escapes them regardless of what storage returned. Empty values select the built-in defaults. API/SSE profiles are unaffected: machine endpoints keep the JSON error shape, as do Website requests whose client sends `Accept: application/json` — an API client never receives the HTML page.

## SSE and streaming API profiles

In **Applications → Add/Edit → Endpoint type**, choose **Website** (default), **API**, or **SSE / streaming API**. The endpoint type is stored per host in PostgreSQL. Streaming window tuning is in **Policies → Signature protection → API methods and stream inspection**. Streaming profiles flush every upstream read immediately and allow up to two minutes for upstream response headers (Website/API default to 30 seconds). They do not buffer the entire response or impose the five-second buffered-body timer. A correct `text/event-stream` response receives streaming handling automatically, including on Web hosts. Other streaming text/NDJSON endpoints should explicitly select the streaming profile.

Response inspection remains policy-controlled and Off by default. When enabled, streaming text uses overlapping, bounded windows instead of buffering to EOF. The policy window is 4096–65536 bytes, capped by its response-body limit. New dashboard policies start with an explicit 8192-byte policy window. Existing policies without an override preserve the legacy host window (default 8192) until explicitly changed. Reads are at most half a window; a response-only CRS transaction inspects each delivered chunk together with preceding window bytes before the next read. The final chunk is inspected before EOF. Windows have independent anomaly scores, use response/path/client exclusions and do not recreate the original request-body transaction. Patterns longer than a window, cross-window score accumulation, protocol semantics and prompt-injection intent are not covered.

**Delivery precedes window inspection.** This preserves immediate first-chunk delivery, but matching bytes can reach the client. In response Block, a match stops subsequent output: the client can receive a truncated stream/transport error with the original status (often 200), not a retroactive 502. Observe records detection and preserves every byte. Use Web with buffered inspection where withholding sensitive content is required. Window checks consume CPU and can add spacing between chunks; no zero-overhead or fixed TTFT guarantee is claimed.

Eligible streaming types are SSE, NDJSON and the text/JSON/XML types above. Binary gRPC messages, WebSocket frames and arbitrary encodings have no body inspection. Identity encoding is requested; unsupported encoding follows the existing Block/Observe behavior before streaming begins. Headers still undergo the existing response-header checks. The request-body ceiling/oversize choice remains the selected policy's setting; streaming does not silently waive request protection.

Logs include `stream_bytes`, `stream_windows` and `response_inspection` (`stream_windows`, `stream_observed_match`, `stream_match`, `stream_busy`, `stream_error`, `stream_unavailable`, `argument_limit`). Byte counts exclude duplicate overlap; windows overlap and counts are not unique detections. Logs are emitted when the request ends, and client cancellation may end a stream before its last delivered chunk is inspected. Busy/error/unavailable checks terminate in Block and mark incomplete coverage in Observe; there is no unbounded pending inspection queue. Stream bodies are not retained as evidence.

## Accepted HTTP methods and API starting settings

With automatic method defaults, Website uses the CRS source’s method list (GET, HEAD, POST and OPTIONS in the bundled set). API and SSE additionally allow PUT, PATCH and DELETE, so normal REST updates do not trigger CRS911100 merely because of their method. TRACE and CONNECT are not part of the automatic defaults. The policy can specify up to 16 explicit methods under **API methods and stream inspection**; explicit lists override endpoint defaults and match complete method tokens. Explicit lists are enforced natively by the gateway — block mode rejects disallowed methods (`method_not_allowed` signal, HTTP 403) and observe mode signals `method_would_block` — so deliberately excluding or curating out rule911100 no longer disarms an explicitly configured allowlist; the automatic endpoint defaults remain coupled to the CRS method rule. Other attack signatures remain active.

**Use API starting settings** explicitly fills the unsaved policy form with Observe, Standard sensitivity, a 1 MiB request ceiling, common API methods, an 8 KiB policy stream window, response inspection Off and bot/empty-User-Agent checks Off. It keeps selected rules, assignments, flood budgets and connection limits. Review and Save to apply. It does not create upstream credentials or distinguish harmless programming examples from attacks: keep new AI services in Observe while tuning targeted exceptions. SQLi/XSS checks are not silently removed.

## GraphQL endpoints

GraphQL requests carry program syntax in the `query` argument, and two bundled CRS heuristics read that syntax as an attack under Baseline:

- **942190** (SQL-injection heuristic) matches `\b(user|database|schema|current_user|connection_id)\s*?\(` — GraphQL field-with-arguments syntax whenever the field name is also a SQL keyword, for example `user(id: 42)`. Prefixed fields such as `updateUser(...)` do not match the word boundary, which is why some mutations pass while simpler queries are blocked.
- **932235** (Unix command injection) matches command names from its list; the Relay pagination field `node` after a brace (`{ node { ... } }`) is the common false positive.
- **949110** in blocked requests is the anomaly-score aggregator, not a detector: it fires because the two rules above already scored the query text, and it stops blocking once they stop scoring. The aggregator cannot be excluded by design.

In the policy editor's **Signature protection → Signature exceptions** section, **Add GraphQL exception** fills a scoped exception for rules 942190 and 932235 on path prefix `/graphql` with parameters `query, json.query`. Adjust the path prefix to the real endpoint and Save the policy to apply. `query` covers GET and form submissions; `json.query` is the name the JSON body processor assigns the argument inside `{"query": ...}` bodies.

The preset keeps protection on:

- `variables` (flattened as `json.variables.*`) and every other argument stay fully inspected, including by 942190 and 932235 themselves — SQL injection in a variable value is still blocked.
- All other rules still inspect the `query` argument; a SQL-injection string inside a query still trips sibling detectors such as 942100.
- The exclusion applies only to the configured path prefix; the same body on other paths keeps full coverage.

This uses scoped exclusions rather than a GraphQL body processor that would inspect argument values instead of query syntax. The preset changes no parsing and stays inside the validated exclusion surface (strict key checking, rule-ID ranges, at most 16 parameter names); a processor would be a larger change with its own evasion questions and is not required to clear ordinary GraphQL traffic.

Limits: batched requests (top-level JSON arrays) flatten to `json.<index>.query`, which exact parameter names cannot enumerate — a batch containing a triggering field name stays blocked; send such operations as individual requests or review them on the evidence page. Bodies with a raw `application/graphql` content type are governed by the CRS content-type checks. The corpus test covering field arguments, variables, fragments, aliases, directives, input objects, subscriptions, introspection, batching and the still-blocked injection controls lives in `internal/app/graphql_exceptions_test.go`.

## Policy connection and streaming safeguards

Under **Policies → Bot & flood protection → Connection and stream limits**, enable limits and configure:

| Setting | Starting value | Range |
| --- | --- | --- |
| Concurrent requests per application | 100 | 1–10000 |
| Concurrent requests per client | 10 | 1–application cap |
| Maximum upstream request duration | 900 seconds | 1–86400 seconds |
| Idle time without upstream/upload/delivery progress | 60 seconds | 1–3600 seconds |

Existing policies have these safeguards disabled. They count admitted upstream requests, including SSE and ordinary API calls, per application, selected policy and replica. **They remain local even when request-rate counters use Redis.** Multiply the per-replica budget when sizing an installation; these are replica safeguards, not a global backend quota. Client caps use resolved IPs, so users sharing an egress address can share a budget. Unresolved trusted-proxy identities fall back to the peer for limiting.

Block enforces. Observe records exceedances without cutting off otherwise allowed requests; Off disables the limits. Full WAF bypass skips them. A new request above an enforcing connection cap receives 429 and Retry-After. Duration/idle cancellation before response headers returns 504 (JSON for API/SSE); after streaming starts it terminates the stream with its original status, commonly 200. An expired upstream error response is subject to the same cutoff. Only a gateway-generated timeout before headers gets a fixed, bounded error-reporting allowance.

Uploads reset idle progress as their body is forwarded; this does not remove the listener’s existing request-read bounds. WebSocket upgrades retain their read/write transport and are not timed as idle from unobserved frames; maximum duration still closes them. Durations include waiting for the upstream response. Client disconnects, errors and completion release admission slots. Reloading a policy does not reset active connection counts; requests already admitted retain their original settings, and new requests use the refreshed policy. No PostgreSQL lookup is added to request admission.

Request signals include `connection_limit_exceeded`, `upstream_duration_exceeded` and `upstream_idle_timeout`. Stream requests are still logged when they end. Offline simulation warns that live connection counts and duration/idle behavior cannot be reconstructed from recorded request metadata; validate them with live test streams.
