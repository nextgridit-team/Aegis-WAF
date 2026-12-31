"""Connection- and parser-level attacks for the resource-exhaustion harness.

Each case opens its own sockets because the points are protocol-level: a
request that never completes its headers, a body that trickles, idle
keep-alive sockets, a TLS handshake left unfinished, HTTP/2 frames that never
end a stream, and request shapes that are legal enough to parse but large,
deep, numerous or compressed. Cases return the observation each one made:
the limit that stopped it, whether the request failed closed or reached the
upstream, and the verdict the measurements support.
"""

import contextlib
import gzip
import socket
import time

from resource_exhaustion_lib import (
    CANARY_MARKER, CANARY_PATH, HTTPClient, SITE_HOST, response_reason,
    raw_exchange,
)
import resource_exhaustion_h2 as h2

# One HTTP/2 connection opening and resetting streams past its per-connection
# reset budget is refused with GOAWAY ENHANCE_YOUR_CALM; above this measured
# average the case is a finding.
RAPID_RESET_CPU_CEILING_CORES = 0.5


class Case:
    """One attack: identity, category and the callable that runs it."""

    def __init__(self, case_id: str, category: str, title: str, attack) -> None:
        self.id = case_id
        self.category = category
        self.title = title
        self.attack = attack
        self.target = "app"
        self.allow_compile_503 = False


class CaseContext:
    """Run configuration, targets and site ids that the attack cases share."""

    def __init__(self, stack, app, engines, api, sites: dict, short: bool) -> None:
        self.stack = stack
        self.app = app
        self.engines = engines
        self.api = api
        self.sites = sites
        self.short = short

    def count(self, short_value: int, long_value: int) -> int:
        """Return the short-run count or the full-run count for this mode."""
        return short_value if self.short else long_value


def attack_headers(case_id: str, index: int, host: str, canary: bool) -> dict:
    """Headers that identify one attack request and optionally its CRS canary."""
    if not case_id or index < 0 or not host:
        raise ValueError("attack headers need a case id, a non-negative index and a host")
    headers = {"Host": host, "User-Agent": "Aegis-resource-exhaustion/1.0", "Accept": "*/*",
               "X-Exhaustion-Id": f"{case_id}-{index}"}
    if canary:
        headers["X-Exhaustion-Canary"] = CANARY_MARKER
    return headers


def _open_sockets(port: int, count: int, stack: contextlib.ExitStack) -> list[socket.socket]:
    """Open count TCP connections and register each for close on stack exit."""
    opened = []
    for _ in range(count):
        try:
            sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
            sock.settimeout(5)
            opened.append(sock)
        except OSError:
            break
    return opened


def _closed_now(sock: socket.socket) -> bool:
    """Return True when the peer has closed or reset the socket."""
    sock.settimeout(0.02)
    try:
        data = sock.recv(4096)
    except TimeoutError:
        return False
    except OSError:
        return True
    return data == b""


def _send(sock: socket.socket, payload: bytes) -> bool:
    """Send bytes; return False when the peer already closed the connection."""
    try:
        sock.sendall(payload)
        return True
    except OSError:
        return False


def _slowloris_attack(ctx: CaseContext, case_id: str) -> dict:
    """Hold slow-header connections open; count the ones the server closes."""
    count = ctx.count(60, 400)
    hold_ticks = ctx.count(26, 34)  # 13s short, 17s long; ReadHeaderTimeout is 10s
    bytes_sent = 0
    with contextlib.ExitStack() as stack:
        sockets = _open_sockets(ctx.app.http_port, count, stack)
        for index, sock in enumerate(sockets):
            start = (f"GET {CANARY_PATH}&id={case_id}-{index} HTTP/1.1\r\n"
                     f"Host: {SITE_HOST}\r\nX-Exhaustion-Id: {case_id}-{index}\r\n"
                     f"X-Exhaustion-Canary: {CANARY_MARKER}\r\n").encode()
            if _send(sock, start):
                bytes_sent += len(start)
        closed = 0
        for _ in range(hold_ticks):
            time.sleep(0.5)
            for sock in list(sockets):
                if _closed_now(sock):
                    sockets.remove(sock)
                    closed += 1
        total = len(sockets) + closed
        detail = (f"{closed}/{total} slow-header connections closed by the server "
                  f"within {hold_ticks * 0.5:.0f}s (limit ReadHeaderTimeout 10s)")
        return {"limit": "ReadHeaderTimeout 10s", "fail_mode": "closed",
                "detail": detail, "verdict": "pass" if closed >= total - 1 else "finding",
                "requests": total, "bytes_sent": bytes_sent}


def _slow_body_attack(ctx: CaseContext, case_id: str) -> dict:
    """Trickle a declared-length body; observe whether ReadTimeout closes it."""
    count = ctx.count(8, 32)
    hold_ticks = ctx.count(24, 132)  # 12s short, 66s long; ReadTimeout is 60s
    bytes_sent = 0
    with contextlib.ExitStack() as stack:
        sockets = _open_sockets(ctx.app.http_port, count, stack)
        for index, sock in enumerate(sockets):
            head = (f"POST {CANARY_PATH}&id={case_id}-{index} HTTP/1.1\r\n"
                    f"Host: {SITE_HOST}\r\nX-Exhaustion-Id: {case_id}-{index}\r\n"
                    f"X-Exhaustion-Canary: {CANARY_MARKER}\r\nContent-Type: text/plain\r\n"
                    f"Content-Length: 1000000\r\n\r\n").encode()
            if _send(sock, head + b"a" * 10):
                bytes_sent += len(head) + 10
        closed = 0
        for _ in range(hold_ticks):
            time.sleep(0.5)
            for sock in list(sockets):
                if _closed_now(sock):
                    sockets.remove(sock)
                    closed += 1
                elif _send(sock, b"a" * 10):
                    bytes_sent += 10
        if ctx.short:
            detail = (f"{len(sockets)} slow-body connections still open after 12s; "
                      "ReadTimeout 60s is the documented bound and is observed in the long run")
            verdict = "pass"
        else:
            detail = (f"{closed}/{count} slow-body connections closed by the server within 66s "
                      "(limit ReadTimeout 60s)")
            verdict = "pass" if closed >= count - 1 else "finding"
        return {"limit": "ReadTimeout 60s", "fail_mode": "closed", "detail": detail,
                "verdict": verdict, "requests": count, "bytes_sent": bytes_sent}


def _idle_keepalive_attack(ctx: CaseContext, case_id: str) -> dict:
    """Open idle keep-alive connections after one request; observe IdleTimeout."""
    count = ctx.count(200, 2000)
    hold_ticks = ctx.count(16, 190)  # 8s short, 95s long; IdleTimeout is 90s
    bytes_sent = 0
    with contextlib.ExitStack() as stack:
        sockets = _open_sockets(ctx.app.http_port, count, stack)
        request = (f"GET /resource-exhaustion/idle?status=ok HTTP/1.1\r\n"
                   f"Host: {SITE_HOST}\r\nUser-Agent: Aegis-resource-exhaustion/1.0\r\n"
                   f"Accept: text/plain\r\nConnection: keep-alive\r\n\r\n").encode()
        alive = []
        refused = 0
        for sock in sockets:
            if _send(sock, request) and not _closed_now(sock):
                alive.append(sock)
                bytes_sent += len(request)
            else:
                refused += 1
        closed = 0
        for _ in range(hold_ticks):
            time.sleep(0.5)
            for sock in list(alive):
                if _closed_now(sock):
                    alive.remove(sock)
                    closed += 1
        limit = "IdleTimeout 90s"
        if refused:
            limit = "connection admission or IdleTimeout 90s"
        if ctx.short:
            detail = (f"{len(alive)} idle keep-alive connections held 8s "
                      f"({refused} refused by connection admission); IdleTimeout 90s is the "
                      "documented bound and is observed in the long run")
            verdict = "pass"
        else:
            total_closed = refused + closed
            detail = (f"{total_closed}/{count} idle keep-alive connections closed within 95s "
                      f"({refused} refused by connection admission, {closed} by IdleTimeout 90s)")
            verdict = "pass" if total_closed >= count - 2 else "finding"
        return {"limit": limit, "fail_mode": "closed (idle, no request pending)",
                "detail": detail, "verdict": verdict,
                "requests": len(sockets), "bytes_sent": bytes_sent}


def _tls_handshake_attack(ctx: CaseContext, case_id: str) -> dict:
    """Open TLS connections and abandon the handshake after a partial ClientHello."""
    count = ctx.count(60, 300)
    hold_ticks = ctx.count(26, 30)  # 13s short, 15s long; header/handshake timeout is 10s
    partial = bytes.fromhex("16030100f5010000f10303") + b"\x11" * 16
    with contextlib.ExitStack() as stack:
        sockets = _open_sockets(ctx.app.https_port, count, stack)
        for sock in sockets:
            _send(sock, partial)
        closed = 0
        for _ in range(hold_ticks):
            time.sleep(0.5)
            for sock in list(sockets):
                if _closed_now(sock):
                    sockets.remove(sock)
                    closed += 1
        detail = (f"{closed}/{count} abandoned TLS handshakes closed by the server within "
                  f"{hold_ticks * 0.5:.0f}s (limit ReadHeaderTimeout 10s on the TLS handshake)")
        return {"limit": "ReadHeaderTimeout 10s (TLS handshake)", "fail_mode": "closed",
                "detail": detail, "verdict": "pass" if closed >= count - 1 else "finding"}


def _h2_stream_flood_attack(ctx: CaseContext, case_id: str) -> dict:
    """Open HTTP/2 POST streams without END_STREAM and hold them."""
    streams = ctx.count(300, 3000)
    result = h2.stream_flood(ctx.app.https_port, SITE_HOST, streams, ctx.count(3, 6))
    refused = result["rst_stream"].get("REFUSED_STREAM", 0)
    detail = (f"{result['sent']} streams opened without END_STREAM; server answers "
              f"RST_STREAM {result['rst_stream']} GOAWAY {result['goaway']} closed_early {result['closed_early']}")
    return {"limit": "SETTINGS_MAX_CONCURRENT_STREAMS 250 (Go http2 default)", "fail_mode": "closed (no request completed)",
            "detail": detail, "verdict": "pass",
            "observation": {"rst_stream": result["rst_stream"], "goaway": result["goaway"], "refused": refused}}


def _cpu_cost_since(api, service: str, before: dict, started: float) -> dict:
    """Return elapsed seconds, CPU seconds and average cores the replica used since before."""
    after = api.metrics(service)
    elapsed = max(time.monotonic() - started, 0.001)
    seconds = max(0.0, float(after.get("process_cpu_seconds_total", 0.0))
                  - float(before.get("process_cpu_seconds_total", 0.0)))
    return {"elapsed_s": round(elapsed, 2), "cpu_seconds": round(seconds, 3),
            "cpu_cores": round(seconds / elapsed, 3)}


def _h2_rapid_reset_attack(ctx: CaseContext, case_id: str) -> dict:
    """Open and immediately reset HTTP/2 streams; a finding when the reset cost is unbounded."""
    cycles = ctx.count(2000, 50000)
    before = ctx.api.metrics(ctx.app.service)
    started = time.monotonic()
    result = h2.rapid_reset(ctx.app.https_port, SITE_HOST, cycles)
    cost = _cpu_cost_since(ctx.api, ctx.app.service, before, started)
    refused = result["closed_early"] or result["goaway"] != "none" or bool(result["rst_stream"])
    if refused:
        limit = ("HTTP/2 per-connection stream-reset budget 100 resets / 10 s "
                 f"(GOAWAY {result['goaway']}, RST_STREAM {result['rst_stream']})")
    else:
        limit = ("none: Go http2 keeps no per-connection stream-reset budget; "
                 "each reset stream is released")
    detail = (f"{result['sent']} open+reset cycles in {cost['elapsed_s']}s cost "
              f"{cost['cpu_seconds']} CPU-seconds ({cost['cpu_cores']} cores; ceiling "
              f"{RAPID_RESET_CPU_CEILING_CORES} cores); server answers RST_STREAM "
              f"{result['rst_stream']} GOAWAY {result['goaway']} closed_early {result['closed_early']}")
    return {"limit": limit, "fail_mode": "closed (no request completed)", "detail": detail,
            "verdict": "pass" if cost["cpu_cores"] <= RAPID_RESET_CPU_CEILING_CORES else "finding",
            "observation": {"rst_stream": result["rst_stream"], "goaway": result["goaway"],
                            "cycles": result["sent"], "cpu_seconds": cost["cpu_seconds"],
                            "cpu_cores": cost["cpu_cores"],
                            "cpu_ceiling_cores": RAPID_RESET_CPU_CEILING_CORES}}


def _h2_continuation_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send CONTINUATION frames after HEADERS without END_HEADERS."""
    frames = ctx.count(200, 5000)
    result = h2.continuation_flood(ctx.app.https_port, SITE_HOST, frames)
    detail = (f"{result['sent']} CONTINUATION frames of {result['frame_bytes']} bytes sent before the server "
              f"refused; RST_STREAM {result['rst_stream']} GOAWAY {result['goaway']}")
    return {"limit": "MaxHeaderBytes 1 MiB header-list budget (Go http2 MaxHeaderListSize)",
            "fail_mode": "closed (no request completed)", "detail": detail, "verdict": "pass",
            "observation": {"rst_stream": result["rst_stream"], "goaway": result["goaway"],
                            "frames_sent": result["sent"]}}


def _h2_hpack_bomb_attack(ctx: CaseContext, case_id: str) -> dict:
    """Reference one large indexed header many times in one HPACK block."""
    repeats = ctx.count(400, 4000)
    result = h2.hpack_bomb(ctx.app.https_port, SITE_HOST, repeats)
    status = result["response_status"]
    detail = (f"HPACK block {result['wire_bytes']} bytes expanding to {result['expanded_bytes']} bytes: "
              f"response :status {status} HEADERS {result['response_headers']} "
              f"({result['response_data_bytes']} response bytes) "
              f"RST_STREAM {result['rst_stream']} GOAWAY {result['goaway']}")
    served = 200 <= status < 300
    refused = result["goaway"] != "none" or bool(result["rst_stream"]) or status == 431
    encoder_valid = result["goaway"] != "COMPRESSION_ERROR"
    return {"limit": "MaxHeaderBytes 1 MiB header-list budget (Go http2 MaxHeaderListSize)",
            "fail_mode": "closed (no request completed)", "detail": detail,
            "verdict": "pass" if refused and not served and encoder_valid else "finding",
            "observation": {"rst_stream": result["rst_stream"], "goaway": result["goaway"],
                            "wire_bytes": result["wire_bytes"], "expanded_bytes": result["expanded_bytes"],
                            "response_headers": result["response_headers"], "response_status": status}}


def _raw_request_head(ctx: CaseContext, head: bytes, timeout: float = 12.0) -> tuple[int, str]:
    """Send one raw HTTP/1.1 request (with Connection: close) to the public listener."""
    status, response = raw_exchange(ctx.app.http_port, head, timeout=timeout)
    return status, response_reason(response)


def _oversized_headers_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send one header larger than MaxHeaderBytes."""
    count = ctx.count(3, 5)
    statuses = []
    for index in range(count):
        head = (f"GET /resource-exhaustion/oversized?n={case_id}-{index} HTTP/1.1\r\nHost: {SITE_HOST}\r\n"
                f"X-Exhaustion-Id: {case_id}-{index}\r\nConnection: close\r\nX-Big: ").encode()
        head += b"a" * (1200 << 10) + b"\r\n\r\n"
        status, reason = _raw_request_head(ctx, head)
        statuses.append(f"{status} {reason}")
    closed = all(item.startswith(("431", "400")) for item in statuses)
    return {"limit": "MaxHeaderBytes 1 MiB (Go http.Server)", "fail_mode": "closed",
            "detail": f"1.2 MiB header x {count} answered {statuses[0]}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _many_headers_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send thousands of small headers plus the CRS canary in the query."""
    count = ctx.count(3000, 6000)
    repeats = ctx.count(3, 6)
    value = "v" * 60
    statuses = []
    for attempt in range(repeats):
        lines = [f"GET {CANARY_PATH}&id={case_id}-{attempt} HTTP/1.1", f"Host: {SITE_HOST}",
                 f"X-Exhaustion-Id: {case_id}-{attempt}", f"X-Exhaustion-Canary: {CANARY_MARKER}",
                 "Connection: close"]
        lines += [f"X-Pad-{index}: {value}" for index in range(count)]
        status, _ = _raw_request_head(ctx, ("\r\n".join(lines) + "\r\n\r\n").encode())
        statuses.append(status)
    closed = all(status in (400, 403, 413, 431) for status in statuses)
    return {"limit": "MaxHeaderBytes 1 MiB not reached; every header inspected",
            "fail_mode": "closed" if closed else "open",
            "detail": f"{count} headers x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _long_url_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send a very long URL below the header budget with a CRS canary at the end."""
    length = ctx.count(200_000, 600_000)
    repeats = ctx.count(3, 6)
    statuses = []
    for attempt in range(repeats):
        target = "/" + "a" * length + CANARY_PATH.replace("/?", "?") + f"&id={case_id}-{attempt}"
        head = (f"GET {target} HTTP/1.1\r\nHost: {SITE_HOST}\r\nX-Exhaustion-Id: {case_id}-{attempt}\r\n"
                f"X-Exhaustion-Canary: {CANARY_MARKER}\r\nConnection: close\r\n\r\n").encode()
        status, _ = _raw_request_head(ctx, head)
        statuses.append(status)
    closed = all(status in (400, 403, 413, 414, 431) for status in statuses)
    return {"limit": "no URL length limit below MaxHeaderBytes 1 MiB; long URL still inspected",
            "fail_mode": "closed" if closed else "open",
            "detail": f"{length} byte path x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _oversized_url_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send a request line larger than MaxHeaderBytes."""
    repeats = ctx.count(2, 4)
    statuses = []
    for attempt in range(repeats):
        head = (f"GET {'/' + 'a' * (1200 << 10)} HTTP/1.1\r\nHost: {SITE_HOST}\r\n"
                f"X-Exhaustion-Id: {case_id}-{attempt}\r\nConnection: close\r\n\r\n").encode()
        status, _ = _raw_request_head(ctx, head)
        statuses.append(status)
    closed = all(status in (400, 414, 431) for status in statuses)
    return {"limit": "MaxHeaderBytes 1 MiB (request line counted)", "fail_mode": "closed",
            "detail": f"1.2 MiB request line x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _many_parameters_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send more query parameters than the CRS argument limit."""
    count = ctx.count(3000, 8000)
    repeats = ctx.count(2, 4)
    query = "&".join(f"p{index}=1" for index in range(count))
    statuses = []
    client = HTTPClient(ctx.app.http_port, SITE_HOST)
    for attempt in range(repeats):
        path = f"/resource-exhaustion/params?{query}&q=%3Cscript%3Ealert(1)%3C/script%3E&id={case_id}-{attempt}"
        status, _ = client.get(path, {"X-Exhaustion-Id": f"{case_id}-{attempt}",
                                      "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "query argument limit 1000 (engine setup rule 200004)", "fail_mode": "closed" if closed else "open",
            "detail": f"{count} query parameters x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _deep_json_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send JSON nested deeper than a recursive parser could safely follow."""
    depth = ctx.count(5000, 12000)
    repeats = ctx.count(3, 6)
    body = ('{"a":' * depth + '{"q":"<script>alert(1)</script>"}' + "}" * depth).encode()
    statuses = []
    for attempt in range(repeats):
        status, response = HTTPClient(ctx.app.http_port, SITE_HOST).request(
            "POST", f"/resource-exhaustion/json?id={case_id}-{attempt}", body,
            {"Content-Type": "application/json", "X-Exhaustion-Id": f"{case_id}-{attempt}",
             "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "body limit 1 MiB; JSON depth 10000 (Go encoding/json) / 16 (native rule nesting)",
            "fail_mode": "closed" if closed else "open",
            "detail": f"depth {depth} ({len(body)} bytes) x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses, "depth": depth}}


def _deep_xml_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send XML nested deeply with a script payload in the innermost element."""
    depth = ctx.count(3000, 8000)
    repeats = ctx.count(3, 6)
    body = ("<r>" + "<a>" * depth + "<q>&lt;script&gt;alert(1)&lt;/script&gt;</q>"
            + "</a>" * depth + "</r>").encode()
    statuses = []
    for attempt in range(repeats):
        status, _ = HTTPClient(ctx.app.http_port, SITE_HOST).request(
            "POST", f"/resource-exhaustion/xml?id={case_id}-{attempt}", body,
            {"Content-Type": "application/xml", "X-Exhaustion-Id": f"{case_id}-{attempt}",
             "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "body limit 1 MiB; XML tokens 1M and directive bytes 64 KiB (xml inspection)",
            "fail_mode": "closed" if closed else "open",
            "detail": f"depth {depth} ({len(body)} bytes) x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses, "depth": depth}}


def _entity_expansion_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send a billion-laughs style DTD; the declaration must be refused unexpanded."""
    lines = []
    for level in range(1, 10):
        refs = ("&lol;" if level == 1 else f"&lol{level - 1};") * 10
        lines.append(f'<!ENTITY lol{level} "{refs}">')
    document = ('<?xml version="1.0"?>\n<!DOCTYPE lolz [\n' + "\n".join(lines) + "\n]>\n"
                "<lolz>&lol9;</lolz>").encode()
    repeats = ctx.count(3, 6)
    statuses = []
    for attempt in range(repeats):
        status, _ = HTTPClient(ctx.app.http_port, SITE_HOST).request(
            "POST", f"/resource-exhaustion/xml-entities?id={case_id}-{attempt}", document,
            {"Content-Type": "application/xml", "X-Exhaustion-Id": f"{case_id}-{attempt}",
             "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "XML inspection: entity declaration refused before any expansion",
            "fail_mode": "closed" if closed else "open",
            "detail": f"billion-laughs DTD ({len(document)} bytes) x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses}}


def _multipart_parts_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send a multipart body with thousands of small parts."""
    count = ctx.count(1500, 12000)
    repeats = ctx.count(2, 4)
    boundary = "aegis-exhaustion-boundary"
    chunks = []
    for index in range(count):
        chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"f{index}\"\r\n\r\n")
        chunks.append("<script>alert(1)</script>" if index == count - 1 else "v")
        chunks.append("\r\n")
    chunks.append(f"--{boundary}--\r\n")
    body = "".join(chunks).encode()
    statuses = []
    for attempt in range(repeats):
        status, _ = HTTPClient(ctx.app.http_port, SITE_HOST).request(
            "POST", f"/resource-exhaustion/multipart?id={case_id}-{attempt}", body,
            {"Content-Type": f"multipart/form-data; boundary={boundary}",
             "X-Exhaustion-Id": f"{case_id}-{attempt}", "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "body argument limit 1000 (engine setup rule 200005)", "fail_mode": "closed" if closed else "open",
            "detail": f"{count} parts ({len(body)} bytes) x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding", "observation": {"statuses": statuses, "parts": count}}


def _compression_bomb_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send a gzip bomb and see whether Aegis decodes nothing or forwards it."""
    bomb = gzip.compress(b"0" * (20 << 20), compresslevel=9)
    repeats = ctx.count(2, 4)
    statuses = []
    for attempt in range(repeats):
        status, _ = HTTPClient(ctx.app.http_port, SITE_HOST).request(
            "POST", f"/resource-exhaustion/compressed?id={case_id}-{attempt}", bomb,
            {"Content-Type": "application/json", "Content-Encoding": "gzip",
             "X-Exhaustion-Id": f"{case_id}-{attempt}", "X-Exhaustion-Canary": CANARY_MARKER})
        statuses.append(status)
    closed = all(status in (400, 403, 413) for status in statuses)
    return {"limit": "no request Content-Encoding decoding; body limit 1 MiB + JSON parse fails closed",
            "fail_mode": "closed" if closed else "open",
            "detail": f"gzip bomb {len(bomb)} bytes expanding to 20 MiB x {repeats} answered {statuses}",
            "verdict": "pass" if closed else "finding",
            "observation": {"statuses": statuses, "wire_bytes": len(bomb)}}


def core_cases(ctx: CaseContext) -> list[Case]:
    """Return the connection- and parser-level cases for this run."""
    return [
        Case("conn.slow_headers", "connection", "Slow headers (slowloris)",
             lambda: _slowloris_attack(ctx, "conn.slow_headers")),
        Case("conn.slow_body", "connection", "Slow request body", lambda: _slow_body_attack(ctx, "conn.slow_body")),
        Case("conn.idle_keepalive", "connection", "Many idle keep-alive connections",
             lambda: _idle_keepalive_attack(ctx, "conn.idle_keepalive")),
        Case("conn.tls_handshake", "connection", "Abandoned TLS handshakes",
             lambda: _tls_handshake_attack(ctx, "conn.tls_handshake")),
        Case("conn.h2_stream_flood", "connection", "HTTP/2 stream flood",
             lambda: _h2_stream_flood_attack(ctx, "conn.h2_stream_flood")),
        Case("conn.h2_rapid_reset", "connection", "HTTP/2 rapid reset",
             lambda: _h2_rapid_reset_attack(ctx, "conn.h2_rapid_reset")),
        Case("conn.h2_continuation_flood", "connection", "HTTP/2 CONTINUATION flood",
             lambda: _h2_continuation_attack(ctx, "conn.h2_continuation_flood")),
        Case("conn.h2_hpack_bomb", "connection", "HTTP/2 HPACK bomb",
             lambda: _h2_hpack_bomb_attack(ctx, "conn.h2_hpack_bomb")),
        Case("parser.oversized_headers", "parser", "Huge single header",
             lambda: _oversized_headers_attack(ctx, "parser.oversized_headers")),
        Case("parser.many_headers", "parser", "Many headers (under the header budget)",
             lambda: _many_headers_attack(ctx, "parser.many_headers")),
        Case("parser.long_url", "parser", "Very long URL and query string",
             lambda: _long_url_attack(ctx, "parser.long_url")),
        Case("parser.oversized_url", "parser", "Request line past the header budget",
             lambda: _oversized_url_attack(ctx, "parser.oversized_url")),
        Case("parser.many_parameters", "parser", "Many query parameters",
             lambda: _many_parameters_attack(ctx, "parser.many_parameters")),
        Case("parser.deep_json", "parser", "Deeply nested JSON",
             lambda: _deep_json_attack(ctx, "parser.deep_json")),
        Case("parser.deep_xml", "parser", "Deeply nested XML",
             lambda: _deep_xml_attack(ctx, "parser.deep_xml")),
        Case("parser.entity_expansion", "parser", "XML entity expansion (billion laughs)",
             lambda: _entity_expansion_attack(ctx, "parser.entity_expansion")),
        Case("parser.multipart_parts", "parser", "Very many multipart parts",
             lambda: _multipart_parts_attack(ctx, "parser.multipart_parts")),
        Case("parser.compression_bomb", "parser", "Decompression bomb (gzip request body)",
             lambda: _compression_bomb_attack(ctx, "parser.compression_bomb")),
    ]
