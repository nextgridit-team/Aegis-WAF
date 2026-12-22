# Change history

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

## Unreleased — API contract import and endpoint inventory (#237)

- **Applications declare their API surface.** `POST /api/sites/{id}/api-contract` imports an OpenAPI 3.0/3.1 document (JSON object or YAML text) per application; each import is versioned and audited (`api_contract.imported`), and the derived endpoint inventory replaces the previous one wholesale. `GET /api/sites/{id}/api-contract` summarizes the current import; `GET /api/sites/{id}/api-contract/endpoints` lists its inventory — method, path template, parameters (name, location, required) and request content types — ordered by path then method.
- **The parse is strict and bounded (schema 38).** No external reference fetching, no code execution, no speculative parsing; OpenAPI/Swagger-2.0 documents and malformed input are rejected with a clear 400 before anything is stored. Hard caps bound paths (2,000), endpoints (16,000), parameters per operation (64), content types (32), reference depth and total resolutions; NUL bytes are refused because jsonb cannot store them. Path-template parameters the document forgot to declare are inventoried as required path parameters; declared parameters win.
- **Scoped administrators keep their boundary.** The routes reuse the per-application administrator scoping from #142: an out-of-scope application is denied before any handler runs, and the routes are classified in the agent operation catalog (`read` for the reads, `configuration` for the import).

## Unreleased — Task lists, multi-line notes and Boolean searches no longer count as SQL injection (#232)

- **Ordinary lists and notes pass by default.** Prose confirmation read one line of plain words only, so a checklist with "select", "delete" and "from" on different lines was blocked. It now accepts several lines, each with an optional `- ` or `- [ ]` marker, when libinjection clears every line and the whole text, with and without the markers.
- **Boolean searches with an exclusion pass by default.** `(cat OR dog) AND food NOT "grain free"` was blocked by libinjection's own rule (942100). Its SQLi hits are no longer counted when a strict grammar shows that the value cannot be valid SQL. Searches that could be valid SQL, such as `(red OR blue) AND shoes`, still block.
- **Evidence.** The hits stay in the rule IDs. Lists appear in `prose_waived_rule_ids`; searches appear in `search_waived_rule_ids` and add the `search_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behaviour.

## Unreleased — Inert HTML in editor saves no longer counts as XSS (#231)

- **Ordinary CMS and editor saves pass by default.** CRS scores any `style` attribute (941100), any image or styled section (941160) and any HTML comment (941180) as XSS, so visual-editor, newsletter and WordPress block-editor saves reached the default threshold. The new `managed_signatures.markup_confirmation` option (`on`, default, or `off`) does not count those three rules on a request argument when a strict allowlist parser shows that the whole value is inert: only structural and text elements and images, listed attributes, `http`, `https`, `mailto` or same-site links, image files without a query, listed style properties with plain values, and WordPress block comments. Both the raw value and the text CRS matched after decoding must be inert. Anything else counts as before: scripts, event handlers, script URLs, forms, frames, SVG, `position` or `url()` styles, unquoted attributes, other comments, and values over 64 KiB or 4,000 tokens. Every other rule still counts on these values.
- **Evidence.** The hits stay in the rule IDs, are listed in `markup_waived_rule_ids` and add the `markup_confirmed` signal. A field declared in `rich_text_fields` keeps reporting `rich_text_waived`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that must refuse all HTML in its fields should set `managed_signatures.markup_confirmation` to `off`, which restores the previous behavior. In stacked policies, `off` in any of them applies.

## Unreleased — MCP contract documents the policy write/rollback payloads and every catalog route (#113)

- `get_management_contract` accepts an optional `operation` pattern (for example `POST /api/policies/{id}/rollback`) and returns only that operation's documentation and required scope instead of the whole contract.
- The contract documents the policy create/replace, history, rollback and delete payloads from the handlers: the `policyInput` wrapper (`spec`, `applications`, `revision`, `refresh_rules`, `refresh_rule_ids`), revision and 404/409 semantics, the `{revision,target_revision}` rollback body and `{"rolled_back":true}` response.
- The contract ends with a complete MCP operation index (all 124 catalog routes with their required key scopes). Tests enforce that every catalog route stays documented and that index scopes match the live scope function.

## Unreleased — Prose confirmation accepts percent-encoded prose in multipart and JSON values (#217)

- **An encoded sentence is waived like the same sentence as a query value.** Prose confirmation tested only an argument's raw value. Query and urlencoded-form values arrive decoded, but a multipart part or a JSON string from a client that percent- or plus-encoded the text does not. CRS's `urlDecodeUni` transformation decodes it and the SQLi/XSS regex rules match the words, while the waiver saw `%20` and declined, so "union was a great select" passed as `?q=` and blocked as a multipart field. Such a value now also qualifies when exactly one URL-decoding makes it plain prose with no `%` left; libinjection checks the decoded text, the 4 KiB bound applies to the raw value, and libinjection's own rules and every other family still count. Double-encoded values and values that are not prose after one decoding score as before.
- **Upgrade note.** This is on by default for every policy with prose confirmation on. To restore the previous behaviour for a policy, set `managed_signatures.prose_confirmation_decoded` to `off`. Cost on the in-process benchmark: within noise; the decoding runs only for values a 941/942 regex rule matched, once the threshold was reached.

## Unreleased — go-jose bumped to v4.1.9, closing three reachable vulnerabilities on the OIDC sign-in path (#201)

- **The JOSE library behind OIDC sign-in is patched.** `govulncheck` reported three vulnerabilities the code reaches through the application-access OIDC verifier (`finishOIDC` → `IDTokenVerifier.Verify`), all in `github.com/go-jose/go-jose/v4` v4.1.4: GO-2026-6810 (denial of service parsing JWKs with RSA keys), GO-2026-6812 (stack exhaustion parsing deeply nested JSON) and GO-2026-6813 (panics in JSON parsing and CBC-HMAC processing). An OIDC provider's discovery or JWKS response, or a token presented at sign-in, reaches those parsers. The module is bumped to v4.1.9, which fixes all three plus five further upstream advisories (JWK thumbprint RSA validation, embedded unexported JSON fields, header presence detection, RSA size limits in certificate verification, and JWE/JWS recipient and signature caps) and restores `OpaqueSigner` support for unrecognized public key types lost in v4.1.5. `govulncheck ./...` now reports zero reachable vulnerabilities.
- **Upgrade note.** No configuration change and no Aegis API or behavior change; rebuilding the image picks up the patched library. Operators running the previous build should upgrade, since the affected path is the public sign-in flow.

## Unreleased — URL path segments inspected by the argument detectors (#194)

- **Injection in a path segment is scored like injection in a parameter.** At PL1 CRS runs its SQLi, XSS, RCE and template-injection detectors on arguments but only a few traversal and protocol rules on the URL path, so `/api/items/<payload>` passed where `?id=<payload>` blocked — while REST routers bind path segments to handler parameters. Each segment that carries syntax is now added to the main signature pass as an argument named `path.<n>` (its 1-based position; `%2F` stays inside its segment), with the same detectors, threshold, prose confirmation and exclusions; syntax-free segments (letters, digits, `_.:-`: slugs, ids, dates, file names) are skipped. A match adds the `path_signature` signal and a `path_fields` list naming the segments, never their values. More than 32 inspected segments, or one over 4 KiB, records inspection `path_limit` and rejects in Block.
- **Upgrade note.** On by default. A path segment with injection-shaped content (a route parameter carrying a SQL fragment, a template expression or shell metacharacters) can newly reach the threshold; review Observe-mode `path_signature` events before enforcing, and exclude a rule for one segment with a scoped exclusion naming `path.<n>` as its parameter. Revert with `managed_signatures.path_inspection: "off"`. Cost on the in-process inspection benchmark: none for a path whose segments are all syntax-free; about +0.3 ms for a path with two segments that carry syntax.

## Unreleased — CSV and TSV request bodies inspected, not refused (#182)

- **CSV and TSV imports no longer block as false positives.** CRS does not list `text/csv` or `text/tab-separated-values` among allowed request content types, so 920420 refused every such import. With no matching body processor, Coraza also parsed the file as urlencoded, turning its lines into one argument name with line breaks that 921150 scored as header injection, while the cells were never inspected as values. An engine rule now accepts both media types and selects an Aegis body processor that exposes the document as one POST argument, `text_document`, so SQLi, XSS, command injection, traversal and the other CRS argument detectors inspect every cell. One argument rather than one per record keeps routine imports of thousands of lines within the argument limit. Content-Type parameters outside CRS's list (such as RFC 4180's `header=present`) are still refused by 920470, as before.
- **Cost.** The same as sending the file as one form field, which the baseline already accepts: about 0.25 MB/s of body per request on the reference benchmark (a 64 KiB import about 0.25 s). The policy's body limit bounds it.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.text_media_types` to `off`.

## Unreleased — Operator-declared rich-text fields (#192)

- **Benign editor saves no longer block on their own markup.** Rich-text editors submit markdown and HTML that CRS scores as attacks: a landing-page save with `<section style=…><h2>…</h2>` fires libinjection's XSS detector (941100) and the HTML-tag rule (941160), a markdown article with a ```bash fence fires the command rules (932235, 932370) — at the default threshold of 5, either save blocks. The new `managed_signatures.rich_text_fields` option (a list of at most 32 declarations, each a `path_prefix` and up to 16 `argument_names`) names the arguments that carry such content, scoped the way scoped exclusions are. On those fields only, the weight of 941100, 941160, 932235 and 932370 is not counted toward the inbound threshold; the waived hits stay in the rule IDs, are listed in `rich_text_waived_rule_ids` and add the `rich_text_waived` signal, so a review can see exactly what was waived. Every other rule still counts on the declared fields — a script tag (941110), an event handler (941120), a `javascript:` URI (941170/941210) or `941390` payload in a declared field keeps the request blocked — and all rules count everywhere else, including the same argument names on other paths and other arguments of the same request. Declarations are validated with named 400s (unknown keys, missing or non-`/` path prefixes, name shape, count caps), canonicalized so identical declarations share one engine, composed by union when policies stack, and editable as a JSON textarea in the policy editor.
- **Upgrade note.** Off by default: no declaration, no change — existing policies keep their exact behavior. The waiver set is fixed to the four rules above; it deliberately excludes the script-tag, event-handler and URL-scheme XSS classes. The form-003/form-005 corpus saves (markdown draft, landing-page HTML) pass with declarations for their fields while attack payloads in those same fields still block.
- **Docs twins repaired.** `docs/management-api.md` and `internal/app/agent_management_contract.md` are byte-identical again (CI `cmp`): the contract had missed the #165 XML-prose tail and the #171 `xml_inspection_strict`/`xml_media_types` sentences, and the API doc carried a doubled `header_inspection` word; both files now carry the identical paragraph including this feature.

## Unreleased — Per-application administrator authority scoping (#142)

- **Administrators can be limited to explicit application sets.** An administrator record now carries an application scope: `all` — the default, and the scope every existing administrator keeps — or an explicit array of application ids, set at creation (`POST /administrators` with `application_scope`) or later (`PUT /administrators/{id}/scope`, owner-only; an administrator cannot change their own scope). The scope is loaded with the session and enforced by the gateway on every request before any handler runs, fail closed: a scoped administrator may operate only on their applications (sites, per-site settings, application access, custom rules, policies, rule feeds, log reads filtered by an in-scope `site_id`), while workspace-wide authorities, unfiltered collection reads and unresolvable objects are denied with 403. Self-service (password, MFA, sessions) is unaffected, and changes bind existing sessions immediately. `administrator.created` and `administrator.scope_changed` audit rows record the role and scope context.
- **Upgrade note (schema 35).** Existing installations add the `application_scope` column with the default `"all"`; every pre-existing administrator keeps full authority until an owner narrows them explicitly.

## Unreleased — XML inspection hardening: PUBLIC-DTD strict option and tokenizer-error fallback (#171)

- **A strict option refuses PUBLIC no-subset DOCTYPEs that carry a system literal.** A PUBLIC DOCTYPE without an internal subset is recorded as `xml_public_dtd` and allowed by default — but the system literal is what a resolving parser fetches, indistinguishable from SYSTEM in effect, so a `file:///etc/passwd` literal rides a benign-looking plist DOCTYPE. The new `managed_signatures.xml_inspection_strict` option (`off`, default, or `on`) refuses such DOCTYPEs like SYSTEM; PUBLIC DOCTYPEs without a system literal keep the `xml_public_dtd` record and pass in both modes, preserving plist and legacy-XHTML compatibility.
- **The tokenizer-error fallback no longer misses DOCTYPEs.** When the XML tokenizer errors, the fallback checked only for `<!ENTITY` — a SYSTEM or PUBLIC DOCTYPE in the bytes after a malformed prolog was missed. The fallback now also scans the remaining bytes for DOCTYPE declarations and classifies them with the same rules (the strict option included); the existing `<!ENTITY` fallback behavior is unchanged.
- **Docs.** The XML inspection latency claim is reworded to the measured range (~+11–21% relative, ~20–35 µs absolute on the in-process inspection benchmark), and one sentence notes that non-UTF-8/16 encodings (EBCDIC, UTF-32) are opaque to the layer, mitigated by the unparseable-body denial unless that rule is excluded.

## Unreleased — Structural confirmation of GraphQL documents (#166)

- **Valid GraphQL documents no longer block on query syntax alone.** CRS reads GraphQL selection syntax as SQL or shell: `user(id: …)` matches the SQL function-call rule 942190, the Relay field `node` the command-name rule 932235, and so on. Managed signatures now parse the GraphQL-over-HTTP argument (`query` in the query string or form, `query` in a JSON body or in each element of a batch) with a strict, bounded GraphQL executable-document parser. When every value of that argument is a valid document, the weight of command-injection (932), XSS (941) and SQLi (942) regex rules on it is not counted toward the inbound threshold, and the document's string literals, decoded, are run through the CRS attack detectors on their own; a literal those detectors block still blocks. libinjection rules (941100, 941101, 942100) on the whole argument, every other rule family, and every other argument (variables, operation name) always count. A value that does not parse, or exceeds a bound (64 KiB per document, 20,000 tokens, depth 64, 256 string literals), scores exactly as before. A request that would confirm more than sixteen documents — a large batch — confirms none of them, so every document in the batch scores exactly as before; the cap is a count and never depends on the order the arguments happen to be iterated in (#176). The result names the arguments in `graphql_fields` and the rules in `graphql_waived_rule_ids`, and the access log carries the `graphql_confirmed` signal. Literals inspected and matched appear in the `decoded` evidence with the chain `graphql_string`.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones, and works independently of `prose_confirmation` and `decode_inspection`. The opt-in "Add GraphQL exception" preset keeps working. To restore the previous behavior for a policy, set `managed_signatures.graphql_confirmation` to `off`.

## Unreleased — Standard XML media types parsed, not blocked (#165)

- **XML documents under their standard media types no longer block as false positives.** CRS's defaults accept only `text/xml`, `application/xml` and `application/soap+xml`; every other standard XML media type — the RFC 6838 `+xml` structured-syntax suffix (`image/svg+xml`, `application/rss+xml`, `application/atom+xml`, `application/xhtml+xml`, `application/mathml+xml`, …) and property lists (`application/x-plist`) — was refused by rule 920420, and when allowed fell into the urlencoded body processor where the raw markup itself scored as XSS (941100/941130/941160/942190). Managed signatures now accept these types and parse them with the engine's own XML body processor, so CRS inspects element content and attribute values instead: benign SVG icons, RSS 2.0 and Atom feeds, XHTML pages, MathML equations and property lists pass, while a script element, an event-handler attribute or injected image markup inside the same documents still blocks. The stock trio routes through the same reader, which also fixes standard RSS 2.0 feeds under `application/xml`: Coraza's stock reader applies an HTML auto-close element list that rejects balanced XML such as `<link>text</link>` as unparseable (engine deny 200002, HTTP 400). Namespace declarations (`xmlns`, `xmlns:*`) are bindings rather than attribute values — the XPath data model excludes them from the attribute axis — and are not inspected as attribute content, since a mandatory namespace URI such as `http://www.w3.org/1999/xhtml` contains the token `xhtml` that rule 941130 matches; prefixed data attributes (`xlink:href`, …) remain inspected. Element text qualifies for prose confirmation exactly like a request argument, so a sentence inside an XHTML page or feed item no longer scores as SQLi. Malformed XML still fails closed as an unparseable body (HTTP 400).
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.xml_media_types` to `off`.

## Unreleased — Inspect custom request header values (#169)

- **Injection in application-defined headers is detected.** At paranoia level 1, CRS runs its SQLi, command-injection, XSS, LFI, PHP and Java detectors on arguments and cookies but only on a few named headers, so a payload in a header such as `X-Customer-Id` or `X-Forwarded-For` was not inspected. Managed signatures now add the values of such headers to the main signature pass as arguments named `header.<lower-case name>`: the same detectors, threshold, prose confirmation and exclusions apply, and a scoped exclusion can name the header as parameter `header.<name>`. Skipped: credentials (`Authorization`, `Proxy-Authorization`, `Cookie`), headers CRS inspects itself (`User-Agent`, `Referer`), registered fields with their own grammar (`Accept*`, `Cache-Control`, `Content-*`, `If-*`, `Range`, `Origin`, `Forwarded`, `Via`, CORS request headers, W3C trace context, every `Sec-*` field, …), and syntax-free values (letters, digits and `_.:-` only, optionally in a comma list: ids, IP addresses, versions, tokens), which cannot carry an injection. Bounds: 64 inspected values and 16 KiB per value; exceeding one records inspection `header_limit` and rejects in Block. Matches add the `header_signature` signal and a `header_fields` list naming the headers, never their values. Inspected header values count toward `argument_limit`.
- **Cost.** Each inspected value costs about as much as one query parameter (roughly 0.2–0.3 ms on the reference benchmark). Syntax-free and skipped headers cost nothing, so a typical proxied request inspects zero or one value.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. A request whose custom header carries what CRS blocks in a parameter is now blocked too. To scope it, add a scoped exclusion with parameter `header.<name>`; to restore the previous behavior for a policy, set `managed_signatures.header_inspection` to `off`.

## Unreleased — XML external entities and external DTDs are refused (#160)

- **XML documents can no longer declare entities, load an external DTD or use XInclude.** CRS reads XML element and attribute values but has no rule for what a document declares in its prolog, so XML external entity (XXE) attacks, entity-expansion bombs and out-of-band DTD fetches reached the application's parser. Managed signatures now tokenize XML request bodies (XML media types, and bodies of any type that start with markup and declare something, including UTF-16 documents) and XML-looking form fields and JSON values. They never expand or fetch anything. An `<!ENTITY …>` declaration, a `<!DOCTYPE … SYSTEM …>` or an XInclude element is refused in Block mode. The access log carries the `xml_entity_declaration`, `xml_external_dtd` or `xml_xinclude` signal and an `xml` record naming the field and kind (never the declaration text). A DOCTYPE with a PUBLIC identifier and no internal subset, as Apple property lists and legacy XHTML use, is allowed and logged as `xml_public_dtd`. Hitting a size or count bound fails closed as inspection `xml_limit`.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. An application that legitimately receives XML with inline entity declarations or SYSTEM DTDs can restore the previous behavior for its policy by setting `managed_signatures.xml_inspection` to `off`.

## Unreleased — Prose confirmation for SQLi/XSS regex hits (#148)

- **Plain sentences no longer block on SQL/JavaScript keywords alone.** CRS's SQLi (942) and XSS (941) regex rules score words such as "union … select" or "JavaScript:" even in ordinary text, and one critical hit blocks at the default threshold. Managed signatures now apply the inbound threshold themselves (CRS rule 949110 runs as `pass`): a regex-only SQLi/XSS hit does not count toward the threshold for a request argument whose raw value is plain prose (words and numbers separated by spaces and `,.!?:`, at most 4 KiB, no quote, operator, bracket or markup) and in which libinjection finds neither SQLi nor XSS. The hit is still logged, the result names it in `prose_waived_rule_ids` and the access log carries the `prose_unconfirmed` signal. libinjection rules (941100, 941101, 942100), every other rule family, and values in headers, cookies or paths always count. The Base64 decode pass (`decode_inspection`) is unchanged: decoded values are scored by CRS's own threshold rule.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.prose_confirmation` to `off`.

## Unreleased — Decode-and-inspect for Base64 payloads (#147)

- **Base64-encoded values are inspected.** Managed signatures now decode argument, cookie, header, path-segment and raw-body values that are Base64 (either alphabet, padded or not, up to 2 nested layers) into text (valid UTF-8, control characters kept) and run them through the CRS attack detectors (LFI, RFI, RCE, PHP, generic, XSS, SQLi, Java) with the policy's paranoia, threshold and exclusions. Credential headers (`Authorization`, `Proxy-Authorization`) and encoded binary are skipped. Blocks carry the `decoded_signature` signal and a `decoded` evidence list naming the field, the transformation chain and the rule IDs, never the decoded text. Bounds: 512 values, 256 KiB decoded text per request, 64 KiB per encoded text value, 2 layers; exceeding one records inspection `decode_limit` and rejects in Block mode.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. A request whose Base64 text decodes to something the CRS detectors already block in plain form is now blocked too. To scope it, add a parameter-scoped exclusion (it covers the decoded form of that parameter); to restore the previous behavior for a policy, set `managed_signatures.decode_inspection` to `off`.

## Unreleased — Technology-scoped guards and follow-mode deselection

- Catalogue rules may publish a `technology_scoped` flag with their `technology` labels. `php-multipart-request-guard` (revision 2) and `node-brotli-request-guard` (revision 3) ship scoped: they enforce only when a policy's `community_mitigations.technologies` lists a matching label and observe otherwise, so upload-dependent applications accept benign multipart/Brotli posts without disabling the guards. Following policies (including the shipped baseline) adopt the revised rules on their next successful sync and observe until the technology is selected; pinned policies keep their frozen snapshots until refreshed. Omitted `technologies` preserves the stored selection on update, and an explicit empty list clears it.
- Follow-mode policies record `deselected` rule IDs when a policy write submits `rule_ids` without an official rule. The deselection applies immediately, survives later syncs (no silent resurrection) and clears on re-selection. `POST /api/rule-feeds/{id}/sync` now summarizes the outcome with `policies_updated` and `rules_deselected` alongside `synced`, and the policy editor exposes an **Application technologies** field. [Policies](docs/policies.md), [rule feeds](docs/rule-feeds.md).

## Unreleased — Aegis detection pack (#149)

- **SecLang detection files ship in the community feed (schema 4).** The signed community release now carries a second artifact kind: a detection pack of ModSecurity-syntax files under `rules/community/detections/*.conf` (NoSQL query operators, LDAP filter injection, SMTP/IMAP command and header injection, server-side template and SSI injection, modern XSS variants). Schema-4 manifests must declare the pack; schema-3 manifests must not carry one, so older engines reject the new artifact kind cleanly at the strict manifest gate instead of mis-parsing it. The pack travels with the same cosign signature, ZIP digest, revision guard and growth caps (≤32 files, 64 KiB per file) as the rule set.
- **Pack rules score through the CRS anomaly engine.** A policy enables `managed_signatures.detection_pack` (baseline default; the web editor exposes it as a checkbox); the engine mounts the pack next to CRS and compiles it into the same WAF. Pack rules use Aegis IDs 600000–609999, run in phase 2 exactly — after CRS initialization, before the blocking evaluation — and carry no disruptive actions: they add to `tx.inbound_anomaly_score_pl1`, so the operator's mode, paranoia level and thresholds keep deciding. Excluded rule IDs and scoped exclusions accept pack IDs like CRS IDs; request attribution names the feed-shipped pack rules.
- **Upgrade note.** Existing baseline policies gain `detection_pack: true` exactly once on upgrade (schema 36 stores per-feed packs); an operator who turns it off afterwards keeps that choice. The one-time marker is the field's presence in the spec, mirroring the community-mitigations upgrade.

## Unreleased — OIDC and LDAP application access

- Add an Application access workspace with provider presets, encrypted credentials, connection diagnostics, per-application groups/roles and session revocation. Support OIDC authorization code flow with PKCE, LDAPS and mandatory LDAP StartTLS.
- Expose the complete configuration and operational workflow through the API and MCP. Application assignment changes use exact-candidate simulation with synthetic identities; provider edits and session revocation have explicit Enforce permissions.
- Keep authentication independent of WAF modes and network bypass. Bind sessions to application/provider revisions, validate them across replicas, exclude login credentials from traffic capture and deny protected traffic during database failure.
- Restrict callbacks to the assigned enabled provider and exact HTTPS URL; reject ambiguous parameters and validate returned issuer identity, including advertised issuer requirements pinned to the login flow.
- Schema 27 and sealed snapshot format 3 require a successful database refresh after upgrade. Existing applications remain public until access is enabled. [Setup, API contract and upgrade behavior](docs/application-access.md).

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
