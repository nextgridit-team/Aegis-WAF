# Request framing and normalisation

Aegis sits between a client and the application, so a disagreement about where
a request ends or what its fields mean can hide traffic from inspection. This
page states what Aegis guarantees about HTTP request framing, what it changes
when it forwards a request, and how the request-smuggling and parser-differential
harness checks those guarantees.

## Ambiguous framing is rejected

The gateways wrap every HTTP and HTTPS listener in a request framing guard
(`internal/app/request_framing.go`). For TLS the guard runs above the TLS
handshake on the decrypted HTTP/1.1 stream. A connection that negotiates h2
through ALPN passes unchanged only while it opens with the HTTP/2 client
preface; an HTTP/1.1 fallback on the same connection still goes through the
guard. HTTP/2 connections pass to the HTTP/2 implementation, which applies its
own framing checks; the guard still watches the client's frame stream for the
per-connection stream-reset budget (100 `RST_STREAM` frames in a 10 s window,
then `GOAWAY` `ENHANCE_YOUR_CALM` and close; see [resource limits](resource-limits.md#http-listeners)).

A request is answered with `400 Bad Request` (`ambiguous request framing
declined`) and the connection is closed without forwarding when it carries:

- both a `Content-Length` header and a `Transfer-Encoding` header, on HTTP/1.1
  and on HTTP/1.0 (where `net/http` would otherwise ignore the
  `Transfer-Encoding` header and use the length);
- more than one `Content-Length` header, whether the values agree or not;
- an obsolete folded header line (a header continuation line starting with a
  space or tab), which could otherwise hide or split a framing header.

Requests rejected by the guard reach neither the application nor its protection
policy: the decision happens at the listener, before `net/http` parses the
request. Each refused request writes one pre-application access row with the
time, the listener (`http` or `https`), the client address, status `400` and
the fixed signal `ambiguous_request_framing`, and it counts as blocked in the
dashboard and metrics. The client address comes from a PROXY protocol header
only when the application named by the host has a trusted-proxy policy that
trusts the transport peer and the header carries an address; an unassigned row
with no configured host keeps the transport peer. The stored host is a single Host header value checked and shortened to
the shared 253-byte host budget; the row names an application only when that
single Host line covers the whole header block, matches a configured
application and, on TLS, agrees with the handshake SNI. Every other refused
row is stored unassigned (site id 0), where only administrators with access to
all applications see it. No raw request bytes, header values or bodies are
stored. Refused rows use the existing access queue and loss counters, so a
flood drops rows instead of slowing traffic and the drops are counted.

The guard forwards every byte it accepts. When a rejected request is
pipelined behind accepted requests on the same connection, the accepted
requests complete normally with their request contexts intact, and their
responses are completed and flushed before the rejection is written. The
rejection follows promptly after the last accepted response and the connection
then closes.

Other malformed framing is delegated to `net/http`, which rejects it without
forwarding the request. Under the included baseline policy this includes a
`Content-Length` list (`5, 5`), a non-numeric or negative length, an unsupported
or repeated `Transfer-Encoding` value (501), a bare LF in a chunk-size line, an
oversized chunk size, a malformed chunk terminator, and whitespace before a
header colon. The guard's header-block limit is derived from the listener's
configured `MaxHeaderBytes` and sits above the `MaxHeaderBytes + 4096` read
limit `net/http` accepts before it answers 431, so ambiguous framing is refused
throughout the range `net/http` would otherwise serve. Chunk-size lines are
bounded at 4096 bytes, matching `net/http`.

The HTTP/2 implementation rejects `content-length` with `transfer-encoding`,
any `transfer-encoding` value (`chunked`, `trailers` and other values), a
duplicate, invalid or mismatched `content-length`, and CR or LF in a header
value or `:path`. An HTTP/2 `host` header that disagrees with `:authority` is
accepted and forwarded as HTTP/1.1 with the request authority as the upstream
`Host` (the duplicate header is not forwarded).

## Framing Aegis accepts

The following are forwarded unchanged apart from the normalisation below:

- a single `Content-Length`, including leading zeros, with exactly that many
  body bytes;
- a single `Transfer-Encoding: chunked` (case-insensitive, surrounding
  whitespace ignored) with chunk extensions, leading zeros in the chunk size,
  uppercase hex digits, trailers and an empty body;
- pipelined requests on one connection and sequential requests on an HTTP/1.0
  keep-alive connection;
- bare-LF line endings in HTTP/1.1 headers;
- CR/LF bytes before a request that follows a POST, which `net/http` tolerates
  and the guard parses the same way;
- protocol upgrades (including WebSocket) and `CONNECT`: after the request
  headers the connection is tunnelled untouched.

## What changes on forwarding

Aegis inspects the request as parsed by its HTTP server (Go `net/http`, with
the managed-signature engine's body processors for the selected policy) and
then forwards it through the shared reverse proxy:

- **Headers and hop-by-hop fields.** Header names are canonicalised, hop-by-hop
  fields are removed, and the site's forwarding headers (`X-Forwarded-For`,
  `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Real-IP`) are
  set according to the application's header settings. `Host` is preserved or
  rewritten per the application's `preserve_host` setting. Credentials the
  gateway owns (its own bot and application-access cookies) are stripped.
- **Body bytes.** Request body bytes are forwarded as received; Aegis does not
  rewrite application payloads. The Go transport re-frames a request when the
  upstream connection uses a different transfer coding; the decoded body is
  unchanged.
- **HTTP/2 downgrade.** HTTP/2 requests are forwarded as HTTP/1.1 with an
  ordinary `Host` header from `:authority`.
- **Query string.** Every query string is forwarded to the upstream exactly as
  the client sent it, including the shapes Go's `url.ParseQuery` rejects: a
  semicolon separator, an invalid percent escape, or more parameters than
  `url.ParseQuery` accepts (10,000). Go's reverse proxy re-encodes such a
  query through `url.ParseQuery` before the rewrite step, which drops the
  affected segments — the whole query when every segment is affected — and
  reorders the rest; Aegis puts the inbound raw query back on the outbound
  request so the inspected and forwarded query are the same bytes (#510,
  #1463). The engine's argument limit (rule 200004) bounds the parameter count
  and the argument rules inspect the raw values. A query made only of OData
  options is forwarded the same way; the semicolons that separate nested
  `$expand` options belong to the option syntax, and the strict option grammar
  still confirms the option values (#1110).
- **Field views.** Go's `url.ParseQuery` rejects a whole query string or
  urlencoded form that holds a raw `;` separator or a percent sign not followed
  by two hex digits, while a WHATWG/Node parser keeps the offending text as a
  literal value. Aegis refuses neither carrier. The query is forwarded
  byte-for-byte as described above, and an `application/x-www-form-urlencoded`
  body is forwarded unchanged and scored by the engine's lenient reader, which
  reads a raw `;` inside a pair as part of the value and keeps a bare percent
  sign as literal text — the argument values a WHATWG parser sees (#511,
  #1463). An escaped `%3B` or `%25` decodes as usual, and the inspected prefix
  is bounded by the policy's body limit like any other body. Managed
  signatures still inspect the body and block markup payloads (observed for
  `941100`, `941110`, `941160`, `941390`, `949110`).
- **JSON.** Invalid JSON and trailing content are rejected by inspection.
  Duplicate JSON keys are accepted: managed signature inspection and the Go and
  Node reference parsers take the last value, while custom-rule `json_body`
  conditions treat a document with duplicate keys as unparseable (the fact
  state is `invalid`). Invalid UTF-8 bytes in a JSON string are flagged by rule
  920250 and forwarded unchanged; Go and Node decode them to the replacement
  character.
- **Multipart.** Boundaries are parsed from `Content-Type` (quoted and extra
  parameters accepted); a missing boundary is rejected. Bare LF line endings in
  the body are accepted. File names are decoded and inspected as described
  under [Multipart filename decoding](#multipart-filename-decoding).
- **Charsets.** A media type whose declared charset is not UTF-8 is rejected by
  the managed signatures (rule 920480) before forwarding on the baseline
  policy.

## Multipart filename decoding

The managed-signature engine parses a multipart body with Go's multipart
reader and its own `Content-Disposition` parameter parser. A file name given
in the RFC 5987 extended parameter (`filename*=UTF-8''caf%C3%A9.txt`) is
decoded and inspected as the part's file name (`café.txt`).

When a part carries both `filename` and `filename*`, Aegis inspects both
readings: the decoded extended name and the plain `filename` value. A rule
therefore matches whichever name an application acts on — a Go-based upstream
uses the decoded name, while a plain Node parser that reads only `filename=`
uses the plain one. Aegis keeps this decoding (decided in
[#512](https://github.com/nextgridit-team/Aegis-WAF/issues/512)): the decoded
name is the one a Go upstream uses, and inspecting both readings is an
inspection superset, where aligning with the plain Node reading would hide a
name an application may act on. The `field-multipart-filename-both` harness
case records this documented difference (Aegis and the Go reference inspect
`café.txt`, the Node reference reads `cafe.txt`), and
`field-multipart-filename-star-payload` pins the guarantee by refusing a
payload in the extended name beside a benign plain name.

A part whose file name is given only as `filename*`, with no plain `filename`,
is refused by managed-signature inspection (rule 200003, multipart strict
validation): RFC 7578 section 4.2 does not allow `filename*` in
`multipart/form-data`, and parsers disagree on whether such a part is a file or
a form field. The `field-multipart-filename-star` harness case records that
refusal.

## The differential harness

`tests/request-smuggling.py` sends 81 recorded raw cases (37 framing, 13
HTTP/2 downgrade, 31 field differentials) through a running gateway image to
three reference upstreams in an isolated Compose project: Go `net/http`, a
Node `http` server, and nginx forwarding to the Go echo upstream. All three use only
documentation hosts under `*.framing.example`; no case contacts a live target.

For each case the harness records:

- what Aegis did: the response status, the access-log row (matched managed rule
  IDs, signals, body-inspection error) when the request reached inspection, or
  the listener-level rejection;
- what each upstream acted on: method, path, decoded and raw query, body bytes,
  parsed form, JSON and multipart fields, plus nginx's own normalised URI and
  body log;
- the Go reference's parse of the unproxied request, which stands in for
  Aegis's Go-based inbound inspection view.

Each HTTP/2 case prefixes the request path with `/cases/<case id>`, so the
path class recorded on its access row identifies that case and no other, and
rows are matched by path class and method instead of by time. A mismatched
case prints the matched access rows, the upstream receipts and the HTTP/2
result for every reference target.

Each case is classified as **rejected** (Aegis refused it and no upstream acted
on it), **normalised** (Aegis forwarded it and its inspected view equals what
every upstream acted on) or **differential** (Aegis forwarded a request that
one of its references parsed or acted on differently). The recorded
`expected` outcome is checked on every run; every differential case names its
severity and follow-up issue:

| Case(s) | Differential | Severity | Follow-up |
| --- | --- | --- | --- |
| `field-multipart-filename-both` | RFC 5987 `filename*` decoded by Aegis, plain `filename` used by a plain Node parser (kept and documented, see [Multipart filename decoding](#multipart-filename-decoding)) | Low | [#512](https://github.com/nextgridit-team/Aegis-WAF/issues/512) |
| `field-semicolon-query`, `field-mixed-percent-query`, `field-form-semicolon`, `field-form-invalid-percent` | The Go reference parser rejects a raw `;` or an invalid percent escape and reports no value, while the Node reference keeps the text as a literal value; Aegis forwards the bytes unchanged and inspects the WHATWG reading | Low | [#1475](https://github.com/nextgridit-team/Aegis-WAF/issues/1475) |

The four shapes Go's `url.ParseQuery` rejects (`field-semicolon-query`,
`field-mixed-percent-query`, `field-form-semicolon`,
`field-form-invalid-percent`) are forwarded unchanged and inspected, so the
harness records the difference between the Go and Node reference parsers for
them as a known low difference (follow-up #1475).

Run it locally against a built image:

```sh
docker build -t aegis-waf:verification .
python3 tests/request-smuggling.py aegis-waf:verification --report /tmp/smuggling.json
```

It requires Docker, Python 3 and `openssl`, starts and removes its own Compose
project (PostgreSQL, the gateway and the three references), and exits non-zero
when an observed outcome differs from the recorded expectation. CI runs the same
command after building the pull-request image. The harness's pure classification
and case-table invariants are also covered by `go test ./tests`
(`tests/request_smuggling_test.py`).

Changing an expectation is a reviewed change: update the case in
`tests/request_smuggling_cases.py`, keep the rationale in the pull request, and
close the follow-up issue it references when the underlying behaviour changes.
