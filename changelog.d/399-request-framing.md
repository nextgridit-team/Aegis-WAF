---
category: Security
title: Ambiguous request framing is rejected before forwarding
---
- **Ambiguous framing is rejected, never guessed.** A request carrying both `Content-Length` and `Transfer-Encoding`, more than one `Content-Length` header, or an obsolete folded header line is answered with `400 Bad Request` at the listener, before `net/http` resolves the framing, on the HTTP and HTTPS listeners. The accepted request bytes are forwarded unchanged.
- **HTTP/2 downgrade and field cases are covered.** Requests with conflicting or malformed HTTP/2 `content-length`/`transfer-encoding` headers, CR/LF in header values or `:path`, and field-parsing shapes (duplicate and semicolon query/form parameters, percent escapes, JSON duplicates and comments, multipart boundaries, `filename*` and charsets) are exercised against Go `net/http`, Node and nginx reference upstreams.
- **Parser-differential harness.** `tests/request-smuggling.py` runs 78 recorded raw cases (37 framing, 13 HTTP/2 downgrade, 28 field differentials) through a built gateway image in an isolated Compose project, using documentation hosts only, and runs in CI after the image build. Its findings are tracked in follow-up issues #510 (unparseable query dropped on forward), #511 (urlencoded form parsing differs between Go and WHATWG/Node) and #512 (multipart `filename*` decoding).
- **Documented guarantees.** `docs/request-framing.md` states what Aegis rejects, accepts, normalises and forwards for request framing and field parsing, and how the harness classifies rejected, normalised and differential cases.
