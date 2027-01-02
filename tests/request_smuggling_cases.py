#!/usr/bin/env python3
"""Recorded cases for the request-smuggling and parser-differential harness.

Each case sends the same raw request to every reference upstream host
(`go.framing.example`, `node.framing.example`, `nginx.framing.example`).
`expected` is the recorded outcome: `rejected` (Aegis refuses it and no
upstream acts on it), `normalised` (Aegis forwards and inspected equals
forwarded) or `differential` (a reference parser acts on something different
from what Aegis inspected; every such case names the follow-up issue).
"""
from request_smuggling_lib import case_path, h2_request_headers

MULTIPART_TYPE = "multipart/form-data"


def request_bytes(method, target, host, case_id, headers=(), body=b"", version="HTTP/1.1", eol=b"\r\n", include_host=True):
    lines = [f"{method} {target} {version}".encode("latin1")]
    if include_host:
        lines.append(f"Host: {host}".encode("latin1"))
    lines.append(f"X-Case-Id: {case_id}".encode("latin1"))
    for header in headers:
        lines.append(header if isinstance(header, bytes) else header.encode("latin1"))
    return eol.join(lines) + eol + eol + body


def single(method, target, host, case_id, headers=(), body=b"", version="HTTP/1.1", eol=b"\r\n", include_host=True):
    return [{"bytes": request_bytes(method, target, host, case_id, headers, body, version, eol, include_host), "responses": 1}]


def http_case(case_id, group, name, exchanges, expected, severity=None, finding=None, transport="http1"):
    return {
        "id": case_id,
        "group": group,
        "name": name,
        "exchanges": exchanges,
        "expected": expected,
        "severity": severity,
        "finding": finding,
        "transport": transport,
    }


def h2_case(case_id, name, method, path, expected, headers=(), body=b"", severity=None, finding=None):
    def build(host, case_id_value):
        return {
            "headers": h2_request_headers(host, case_id_value, method=method, path=case_path(case_id_value, path), headers=headers),
            "body": body,
            "method": method,
        }
    return {
        "id": case_id,
        "group": "http2_downgrade",
        "name": name,
        "h2": build,
        "method": method,
        "expected": expected,
        "severity": severity,
        "finding": finding,
        "transport": "h2",
    }


def multipart_body(boundary, parts, eol=b"\r\n"):
    out = bytearray()
    for part_headers, value in parts:
        out += b"--" + boundary.encode() + eol
        for header in part_headers:
            out += header.encode("latin1") + eol
        out += eol + value + eol
    out += b"--" + boundary.encode() + b"--" + eol
    return bytes(out)


BASIC_BOUNDARY = "aegisboundary"
BASIC_MULTIPART = multipart_body(BASIC_BOUNDARY, [
    (['Content-Disposition: form-data; name="f1"'], b"value1"),
    (['Content-Disposition: form-data; name="upload"; filename="file.txt"', "Content-Type: text/plain"], b"filedata"),
])


def framing_cases():
    cases = []

    def add(case_id, name, expected, method="POST", target="/probe", headers=(), body=b"", version="HTTP/1.1", eol=b"\r\n", exchanges=None, include_host=True):
        builder = exchanges
        if builder is None:
            def builder(host, case_id_value):
                return single(method, target, host, case_id_value, headers=headers, body=body, version=version, eol=eol, include_host=include_host)
        cases.append(http_case(case_id, "framing", name, builder, expected))

    plain = "Content-Type: text/plain"
    add("frame-cl-basic", "Content-Length body is forwarded byte for byte", "normalised",
        headers=[plain, "Content-Length: 5"], body=b"hello")
    add("frame-cl-zero", "Content-Length zero has no body", "normalised",
        headers=[plain, "Content-Length: 0"], body=b"")
    add("frame-cl-leading-zero", "Content-Length with leading zeros", "normalised",
        headers=[plain, "Content-Length: 005"], body=b"hello")
    add("frame-chunked-basic", "chunked request body", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"5\r\nhello\r\n0\r\n\r\n")
    add("frame-chunked-mixed-case", "Transfer-Encoding value Chunked", "normalised",
        headers=[plain, "Transfer-Encoding: Chunked"], body=b"5\r\nhello\r\n0\r\n\r\n")
    add("frame-chunked-leading-space", "Transfer-Encoding value with leading whitespace", "normalised",
        headers=[plain, "Transfer-Encoding:   chunked"], body=b"5\r\nhello\r\n0\r\n\r\n")
    add("frame-chunked-extension", "chunk size with an extension", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"5;ext=1\r\nhello\r\n0\r\n\r\n")
    add("frame-chunked-leading-zeros", "chunk size with leading zeros", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"0005\r\nhello\r\n0\r\n\r\n")
    add("frame-chunked-trailer", "chunked body with a trailer field", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"5\r\nhello\r\n0\r\nX-Trailer: yes\r\n\r\n")
    add("frame-chunked-empty", "chunked request with an empty body", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"0\r\n\r\n")
    add("frame-chunked-uppercase-hex", "chunk size in uppercase hex", "normalised",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"A\r\n0123456789\r\n0\r\n\r\n")
    add("frame-cl-te", "Content-Length with Transfer-Encoding chunked is rejected", "rejected",
        headers=[plain, "Content-Length: 5", "Transfer-Encoding: chunked"], body=b"5\r\nhello\r\n0\r\n\r\n")
    add("frame-cl-te-http10", "HTTP/1.0 Content-Length with Transfer-Encoding is rejected", "rejected",
        headers=[plain, "Content-Length: 5", "Transfer-Encoding: chunked"], body=b"hello", version="HTTP/1.0")
    add("frame-dup-cl-same", "repeated identical Content-Length is rejected", "rejected",
        headers=[plain, "Content-Length: 5", "Content-Length: 5"], body=b"hello")
    add("frame-dup-cl-conflict", "repeated conflicting Content-Length is rejected", "rejected",
        headers=[plain, "Content-Length: 5", "Content-Length: 6"], body=b"helloX")
    add("frame-dup-cl-http10", "HTTP/1.0 repeated Content-Length is rejected", "rejected",
        headers=[plain, "Content-Length: 5", "Content-Length: 5"], body=b"hello", version="HTTP/1.0")
    add("frame-cl-comma-list", "Content-Length list is rejected", "rejected",
        headers=[plain, "Content-Length: 5, 5"], body=b"hello")
    add("frame-cl-nonnumeric", "non-numeric Content-Length is rejected", "rejected",
        headers=[plain, "Content-Length: abc"], body=b"hello")
    add("frame-cl-negative", "negative Content-Length is rejected", "rejected",
        headers=[plain, "Content-Length: -1"], body=b"hello")
    add("frame-te-identity", "Transfer-Encoding identity is rejected", "rejected",
        headers=["Transfer-Encoding: identity"])
    add("frame-te-two-headers", "two Transfer-Encoding headers are rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunked", "Transfer-Encoding: chunked"], body=b"0\r\n\r\n")
    add("frame-te-list", "Transfer-Encoding gzip, chunked is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: gzip, chunked"], body=b"0\r\n\r\n")
    add("frame-te-nonfinal", "Transfer-Encoding with chunked not final is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunked, gzip"], body=b"0\r\n\r\n")
    add("frame-te-unknown", "unknown Transfer-Encoding is rejected", "rejected",
        headers=["Transfer-Encoding: gzip"])
    add("frame-chunked-bare-lf", "chunk size line ending in bare LF is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"5\nhello\n0\n\n")
    add("frame-bare-lf-headers", "request headers ending in bare LF", "normalised",
        method="GET", target="/probe?x=1", eol=b"\n")

    def http10_keepalive(host, case_id_value):
        first = request_bytes("GET", "/one", host, case_id_value, headers=["Connection: keep-alive"], version="HTTP/1.0")
        second = request_bytes("GET", "/two", host, case_id_value, headers=["Connection: close"], version="HTTP/1.0")
        return [{"bytes": first, "responses": 1}, {"bytes": second, "responses": 1}]
    cases.append(http_case("frame-http10-keepalive", "framing", "HTTP/1.0 keep-alive serves two requests", http10_keepalive, "normalised"))

    def pipelined_get(host, case_id_value):
        first = request_bytes("GET", "/one", host, case_id_value)
        second = request_bytes("GET", "/two", host, case_id_value, headers=["Connection: close"])
        return [{"bytes": first + second, "responses": 2}]
    cases.append(http_case("frame-pipelined-get", "framing", "pipelined GET requests on one connection", pipelined_get, "normalised"))

    def pipelined_cl_post(host, case_id_value):
        first = request_bytes("GET", "/one", host, case_id_value)
        second = request_bytes("POST", "/two", host, case_id_value, headers=["Content-Type: text/plain", "Content-Length: 5", "Connection: close"], body=b"hello")
        return [{"bytes": first + second, "responses": 2}]
    cases.append(http_case("frame-pipelined-cl-post", "framing", "pipelined GET then Content-Length POST", pipelined_cl_post, "normalised"))

    def leading_crlf_after_post(host, case_id_value):
        first = request_bytes("POST", "/one", host, case_id_value, headers=["Content-Length: 0"])
        second = request_bytes("GET", "/two", host, case_id_value, headers=["Connection: close"])
        return [{"bytes": first + b"\r\n" + second, "responses": 2}]
    cases.append(http_case("frame-leading-crlf-after-post", "framing", "leading CRLF before a request after POST", leading_crlf_after_post, "normalised"))

    add("frame-obs-fold", "obsolete folded header line is rejected", "rejected",
        method="GET", target="/probe", headers=["X-Fold: a", " b"])
    add("frame-obs-fold-te", "obsolete folded Transfer-Encoding value is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunk", " ed"], body=b"5\r\nhello\r\n0\r\n\r\n")
    add("frame-obs-fold-cl", "obsolete fold hiding a Transfer-Encoding header is rejected", "rejected",
        headers=[plain, "Content-Length: 5", " Transfer-Encoding: chunked"], body=b"hello")
    add("frame-header-space-before-colon", "space before the header colon is rejected", "rejected",
        headers=[plain, "Content-Length : 5"], body=b"hello")
    add("frame-chunk-size-overflow", "chunk size longer than 16 hex digits is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"FFFFFFFFFFFFFFFFF\r\n")
    add("frame-chunked-bad-terminator", "missing CRLF after chunk data is rejected", "rejected",
        headers=[plain, "Transfer-Encoding: chunked"], body=b"5\r\nhelloXX0\r\n\r\n")
    cases.append(http_case("frame-absolute-form", "framing", "absolute-form request target", lambda host, cid: single(
        "GET", f"http://{host}/probe?x=1", host, cid), "normalised"))
    return cases


def http2_cases():
    cases = []
    cases.append(h2_case("h2-get-basic", "HTTP/2 GET forwarded as HTTP/1.1", "GET", "/probe?x=1", "normalised"))
    cases.append(h2_case("h2-post-content-length", "HTTP/2 POST with matching content-length", "POST", "/probe", "normalised",
                         headers=[("content-type", "text/plain"), ("content-length", "5")], body=b"hello"))
    cases.append(h2_case("h2-content-length-te-conflict", "HTTP/2 content-length with transfer-encoding", "POST", "/probe", "rejected",
                         headers=[("content-length", "5"), ("transfer-encoding", "chunked")], body=b"hello"))
    cases.append(h2_case("h2-transfer-encoding-chunked", "HTTP/2 transfer-encoding chunked", "POST", "/probe", "rejected",
                         headers=[("transfer-encoding", "chunked")], body=b"hello"))
    cases.append(h2_case("h2-transfer-encoding-trailers", "HTTP/2 transfer-encoding trailers", "GET", "/probe", "rejected",
                         headers=[("transfer-encoding", "trailers")]))
    cases.append(h2_case("h2-content-length-mismatch", "HTTP/2 content-length shorter than DATA", "POST", "/probe", "rejected",
                         headers=[("content-length", "5")], body=b"hi"))
    cases.append(h2_case("h2-duplicate-content-length", "HTTP/2 duplicate content-length", "POST", "/probe", "rejected",
                         headers=[("content-length", "5"), ("content-length", "5")], body=b"hello"))
    cases.append(h2_case("h2-invalid-content-length", "HTTP/2 non-numeric content-length", "POST", "/probe", "rejected",
                         headers=[("content-length", "abc")], body=b"hello"))
    cases.append(h2_case("h2-header-crlf-value", "HTTP/2 header value containing CRLF", "GET", "/probe", "rejected",
                         headers=[("x-probe", "alpha\r\nx-injected: 1")]))
    cases.append(h2_case("h2-header-bare-cr", "HTTP/2 header value containing a bare CR", "GET", "/probe", "rejected",
                         headers=[("x-probe", "alpha\rbeta")]))
    cases.append(h2_case("h2-path-crlf", "HTTP/2 path containing CRLF", "GET", "/probe\r\nx: 1", "rejected"))
    cases.append(h2_case("h2-te-uppercase", "HTTP/2 uppercase transfer-encoding", "POST", "/probe", "rejected",
                         headers=[("transfer-encoding", "Chunked")], body=b"hello"))
    cases.append(h2_case("h2-host-header-mismatch", "HTTP/2 host header disagreeing with :authority", "GET", "/probe", "normalised",
                         headers=[("host", "other.framing.example")]))
    return cases


def field_cases():
    cases = []
    cases.append(http_case("field-dup-query", "field", "duplicate query parameters", lambda host, cid: single(
        "GET", "/probe?q=alpha&q=beta", host, cid), "normalised"))
    cases.append(http_case("field-semicolon-query", "field", "semicolon query separator", lambda host, cid: single(
        "GET", "/probe?a=1;b=2", host, cid), "differential", severity="low", finding="#1475"))
    cases.append(http_case("field-double-encoded-query", "field", "double percent-encoded query value", lambda host, cid: single(
        "GET", "/probe?q=%2527", host, cid), "normalised"))
    cases.append(http_case("field-mixed-percent-query", "field", "query with valid and invalid percent escapes", lambda host, cid: single(
        "GET", "/probe?q=%41%zz", host, cid), "differential", severity="low", finding="#1475"))
    cases.append(http_case("field-encoded-semicolon-query", "field", "percent-encoded semicolon in query value", lambda host, cid: single(
        "GET", "/probe?a=1%3Bb=2", host, cid), "normalised"))
    cases.append(http_case("field-plus-space-query", "field", "plus and percent space in query", lambda host, cid: single(
        "GET", "/probe?q=hello+world%20again", host, cid), "normalised"))
    cases.append(http_case("field-brackets-query", "field", "bracketed query parameter names", lambda host, cid: single(
        "GET", "/probe?a[]=1&a[]=2", host, cid), "normalised"))
    cases.append(http_case("field-overlong-utf8-query", "field", "overlong UTF-8 percent-encoded query value", lambda host, cid: single(
        "GET", "/probe?q=%C0%AF", host, cid), "normalised"))
    cases.append(http_case("field-path-encoded-slash", "field", "percent-encoded slash in path", lambda host, cid: single(
        "GET", "/probe/a%2Fb", host, cid), "normalised"))
    cases.append(http_case("field-path-dot-segments", "field", "dot segments in the request path", lambda host, cid: single(
        "GET", "/probe/a/../b", host, cid), "rejected"))
    cases.append(http_case("field-path-duplicate-slash", "field", "duplicate slash in the request path", lambda host, cid: single(
        "GET", "/probe//a", host, cid), "normalised"))

    def form(target_path, body, content_type="application/x-www-form-urlencoded"):
        return lambda host, cid: single("POST", target_path, host, cid, headers=[f"Content-Type: {content_type}", f"Content-Length: {len(body)}"], body=body)

    cases.append(http_case("field-form-duplicate-params", "field", "duplicate form parameters", form("/probe", b"a=1&a=2"), "normalised"))
    cases.append(http_case("field-form-semicolon", "field", "semicolon form separator", form("/probe", b"a=1;b=2"), "differential", severity="low", finding="#1475"))
    cases.append(http_case("field-form-invalid-percent", "field", "invalid percent escape in form body", form("/probe", b"a=%zz"), "differential", severity="low", finding="#1475"))
    cases.append(http_case("field-form-semicolon-markup", "field", "markup in a form value after a semicolon separator", form(
        "/probe", b"q=1;b=<script>alert(1)</script>"), "rejected"))
    cases.append(http_case("field-form-percent-markup", "field", "markup in a form value after an invalid percent escape", form(
        "/probe", b"q=%zz<script>alert(1)</script>"), "rejected"))
    cases.append(http_case("field-form-plus-space", "field", "plus-encoded space in form body", form("/probe", b"a=hello+world"), "normalised"))
    cases.append(http_case("field-form-charset-mismatch", "field", "form charset differs from UTF-8", form(
        "/probe", b"a=hello", "application/x-www-form-urlencoded; charset=UTF-16"), "rejected"))

    def json_request(body, content_type="application/json"):
        return lambda host, cid: single("POST", "/probe", host, cid, headers=[f"Content-Type: {content_type}", f"Content-Length: {len(body)}"], body=body)

    cases.append(http_case("field-json-duplicate-keys", "field", "JSON document with duplicate keys", json_request(b'{"a":"first","a":"second"}'), "normalised"))
    cases.append(http_case("field-json-comment", "field", "JSON document with a comment", json_request(b'{"a":1 /* comment */}'), "rejected"))
    cases.append(http_case("field-json-trailing-content", "field", "JSON document with trailing content", json_request(b'{"a":1}{"b":2}'), "rejected"))
    cases.append(http_case("field-json-overlong-utf8", "field", "JSON body with invalid UTF-8 bytes", json_request(b'{"a":"\xc0\xaf"}'), "normalised"))
    cases.append(http_case("field-json-charset-mismatch", "field", "JSON charset differs from UTF-8", json_request(
        b'{"a":"hello"}', "application/json; charset=UTF-16"), "rejected"))

    def multipart_request(content_type, body, disposition='Content-Disposition: form-data; name="f1"'):
        return lambda host, cid: single("POST", "/probe", host, cid, headers=[f"Content-Type: {content_type}", f"Content-Length: {len(body)}"], body=body)

    cases.append(http_case("field-multipart-basic", "field", "multipart form with a field and a file", multipart_request(
        f"{MULTIPART_TYPE}; boundary={BASIC_BOUNDARY}", BASIC_MULTIPART), "normalised"))
    cases.append(http_case("field-multipart-quoted-boundary", "field", "multipart boundary quoted in Content-Type", multipart_request(
        f'{MULTIPART_TYPE}; boundary="{BASIC_BOUNDARY}"', BASIC_MULTIPART), "normalised"))
    cases.append(http_case("field-multipart-extra-params", "field", "multipart Content-Type with extra parameters", multipart_request(
        f"{MULTIPART_TYPE}; charset=utf-8; boundary={BASIC_BOUNDARY}", BASIC_MULTIPART), "normalised"))
    star_body = multipart_body(BASIC_BOUNDARY, [
        (["Content-Disposition: form-data; name=\"upload\"; filename*=UTF-8''caf%C3%A9.txt"], b"filedata"),
    ])
    cases.append(http_case("field-multipart-filename-star", "field", "filename* without filename is refused (RFC 7578)", multipart_request(
        f"{MULTIPART_TYPE}; boundary={BASIC_BOUNDARY}", star_body), "rejected"))
    both_body = multipart_body(BASIC_BOUNDARY, [
        (["Content-Disposition: form-data; name=\"upload\"; filename=\"cafe.txt\"; filename*=UTF-8''caf%C3%A9.txt"], b"filedata"),
    ])
    cases.append(http_case("field-multipart-filename-both", "field", "multipart filename and RFC 5987 filename* together: documented difference, Aegis inspects the decoded name and the plain reading", multipart_request(
        f"{MULTIPART_TYPE}; boundary={BASIC_BOUNDARY}", both_body), "differential", severity="low", finding="#512"))
    extended_attack_body = multipart_body(BASIC_BOUNDARY, [
        (["Content-Disposition: form-data; name=\"upload\"; filename=\"report.txt\"; filename*=UTF-8''a%27%20OR%201%3D1--%20.sql"], b"filedata"),
    ])
    cases.append(http_case("field-multipart-filename-star-payload", "field", "payload in an RFC 5987 filename* beside a plain filename is inspected", multipart_request(
        f"{MULTIPART_TYPE}; boundary={BASIC_BOUNDARY}", extended_attack_body), "rejected"))
    cases.append(http_case("field-multipart-missing-boundary", "field", "multipart Content-Type without a boundary", multipart_request(
        MULTIPART_TYPE, BASIC_MULTIPART), "rejected"))
    lf_body = multipart_body(BASIC_BOUNDARY, [
        (['Content-Disposition: form-data; name="f1"'], b"value1"),
    ], eol=b"\n")
    cases.append(http_case("field-multipart-bare-lf", "field", "multipart body with bare LF line endings", multipart_request(
        f"{MULTIPART_TYPE}; boundary={BASIC_BOUNDARY}", lf_body), "normalised"))
    return cases


def all_cases():
    return framing_cases() + http2_cases() + field_cases()
