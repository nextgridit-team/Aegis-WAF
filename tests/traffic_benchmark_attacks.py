"""Hostile-traffic attack streams for benchmark 3.

The slow-header, slow-body, idle-keep-alive and expensive-rule phases reuse the
attack cases of #400 from resource_exhaustion_cases.py and
resource_exhaustion_state.py directly. The benchmark adds the two missing
categories named by #1253: malformed request streams and rapid new-connection
churn. Every stream reports the attacker requests attempted and the wire bytes
sent so the report can attribute Aegis CPU per request and per KB.
"""

from __future__ import annotations

import collections
import contextlib
from dataclasses import dataclass
import socket
import threading
import time

import resource_exhaustion_cases as rx_cases
import resource_exhaustion_state as rx_state
from resource_exhaustion_lib import CANARY_MARKER, CANARY_PATH


@dataclass
class PhaseSpec:
    """One named attack phase in the hostile-traffic benchmark."""

    phase_id: str
    title: str
    kind: str
    reuse: tuple[str, ...] = ()


PHASE_SPECS = (
    PhaseSpec("many_connections", "Many connections (idle keep-alive and rapid churn)",
              "many_connections", ("conn.idle_keepalive",)),
    PhaseSpec("malformed_requests", "Malformed request stream", "timed", ()),
    PhaseSpec("slow_headers", "Slow headers (slowloris)", "reuse", ("conn.slow_headers",)),
    PhaseSpec("slow_body", "Slow request bodies", "reuse", ("conn.slow_body",)),
    PhaseSpec("expensive_rules", "Requests built to make rules expensive", "expensive",
              ("detection.regex_backtracking", "detection.decode_chain")),
    PhaseSpec("mixed", "Mixed hostile traffic", "mixed", ()),
)


def reused_cases(stack, app, api, site_id: int, short: bool) -> dict:
    """Return the #400 attack cases by id for one benchmark stack."""
    ctx = rx_cases.CaseContext(stack, app, app, api,
                               {"main": site_id, "state": site_id, "engines": site_id}, short)
    core = {case.id: case for case in rx_cases.core_cases(ctx)}
    state = {case.id: case for case in rx_state.state_cases(ctx)}
    wanted = {
        "conn.slow_headers": core, "conn.slow_body": core, "conn.idle_keepalive": core,
        "detection.regex_backtracking": state, "detection.decode_chain": state,
    }
    missing = [case_id for case_id, table in wanted.items() if case_id not in table]
    if missing:
        raise RuntimeError(f"resource-exhaustion cases missing: {missing}")
    return {case_id: table[case_id] for case_id, table in wanted.items()}


def malformed_payloads(host: str) -> tuple[bytes, ...]:
    """Build malformed HTTP payloads for the missing malformed-request case."""
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nBad Header Line\r\n\r\n".encode(),
        f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: nope\r\n\r\n".encode(),
        f"GET / HTTP/9.9\r\nHost: {host}\r\n\r\n".encode(),
        (f"POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n"
         "ZZZ\r\n").encode(),
        b"\x00\x01\x02GARBAGE\r\n\r\n",
        (f"GET {CANARY_PATH} HTTP/1.1\r\nHost: {host}\r\nX-Exhaustion-Canary: "
         f"{CANARY_MARKER}\r\nBroken\r\n\r\n").encode(),
    )


def churn_request(host: str) -> bytes:
    """Build one complete normal GET used by the new-connection churn stream."""
    return (f"GET /healthy HTTP/1.1\r\nHost: {host}\r\n"
            "User-Agent: Aegis-benchmark\r\nAccept: text/plain\r\nConnection: close\r\n\r\n").encode()


class _Counters:
    """Thread-safe attacker counters shared by one attack stream."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests = 0
        self.bytes_sent = 0
        self.errors = 0
        self.statuses: collections.Counter[str] = collections.Counter()

    def add(self, status: int, sent: int) -> None:
        """Record one attempted attacker request and its response status."""
        with self._lock:
            self.requests += 1
            self.bytes_sent += sent
            if status:
                self.statuses[str(status)] += 1

    def add_error(self, sent: int) -> None:
        """Record one attempted attacker request that failed at transport level."""
        with self._lock:
            self.requests += 1
            self.bytes_sent += sent
            self.errors += 1

    def note_bytes(self, sent: int) -> None:
        """Add wire bytes sent by an already counted connection attempt."""
        with self._lock:
            self.bytes_sent += sent

    def summary(self) -> dict:
        """Return an observation dictionary with totals and status counts."""
        with self._lock:
            return {"requests": self.requests, "bytes_sent": self.bytes_sent,
                    "errors": self.errors, "statuses": dict(sorted(self.statuses.items()))}


def _raw_attempt(port: int, payload: bytes, counters: _Counters) -> None:
    """Send one raw payload on a fresh socket and record its short response."""
    status = 0
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
            sock.settimeout(0.3)
            sock.sendall(payload)
            try:
                head = sock.recv(256)
                parts = head.split(b"\r\n", 1)[0].split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
            except (socket.timeout, OSError):
                status = 0
    except OSError:
        counters.add_error(len(payload))
        return
    counters.add(status, len(payload))


def _raw_worker(port: int, payloads: tuple[bytes, ...], stop: threading.Event,
                counters: _Counters) -> None:
    """Send rotating raw payloads until stop is set."""
    index = 0
    while not stop.is_set():
        _raw_attempt(port, payloads[index % len(payloads)], counters)
        index += 1
        time.sleep(0.002)


def run_malformed(port: int, host: str, stop: threading.Event, short: bool) -> dict:
    """Run the malformed-request stream until stop is set."""
    counters = _Counters()
    threads = [threading.Thread(target=_raw_worker,
                                args=(port, malformed_payloads(host), stop, counters), daemon=True)
               for _ in range(2 if short else 4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return counters.summary()


def _churn_worker(port: int, host: str, stop: threading.Event, counters: _Counters) -> None:
    """Open a new connection per request until stop is set."""
    payload = churn_request(host)
    while not stop.is_set():
        status = 0
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
                sock.settimeout(1.0)
                sock.sendall(payload)
                head = sock.recv(64)
                parts = head.split(b"\r\n", 1)[0].split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
        except OSError:
            counters.add_error(len(payload))
            time.sleep(0.002)
            continue
        counters.add(status, len(payload))
        time.sleep(0.002)


def run_connection_churn(port: int, host: str, stop: threading.Event, short: bool) -> dict:
    """Run the rapid new-connection churn stream until stop is set."""
    counters = _Counters()
    threads = [threading.Thread(target=_churn_worker, args=(port, host, stop, counters), daemon=True)
               for _ in range(2 if short else 4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return counters.summary()


def _send_bytes(sock: socket.socket, payload: bytes) -> bool:
    """Send payload on one raw socket and return whether the send succeeded."""
    try:
        sock.sendall(payload)
        return True
    except OSError:
        return False


def _open_short_sockets(port: int, counters: _Counters, count: int,
                        stack: contextlib.ExitStack) -> list[socket.socket]:
    """Open up to count short-mode attack sockets, closing them through stack."""
    sockets = []
    for _ in range(count):
        try:
            opened = stack.enter_context(
                socket.create_connection(("127.0.0.1", port), timeout=1.0))
        except OSError:
            counters.add_error(0)
            continue
        opened.settimeout(0.2)
        sockets.append(opened)
    return sockets


def run_short_idle_connections(port: int, host: str, duration: float) -> dict:
    """Short-mode many-connection stream: idle keep-alive sockets held briefly."""
    counters = _Counters()
    request = (f"GET /healthy HTTP/1.1\r\nHost: {host}\r\n"
               "User-Agent: Aegis-benchmark\r\nAccept: text/plain\r\n"
               "Connection: keep-alive\r\n\r\n").encode()
    with contextlib.ExitStack() as stack:
        sockets = _open_short_sockets(port, counters, 60, stack)
        for sock in sockets:
            if _send_bytes(sock, request):
                counters.add(0, len(request))
            else:
                counters.add_error(len(request))
        time.sleep(max(0.0, duration))
    return counters.summary()


def run_short_slow_headers(port: int, host: str, duration: float) -> dict:
    """Short-mode slow-header stream: partial request lines held briefly."""
    counters = _Counters()
    with contextlib.ExitStack() as stack:
        sockets = _open_short_sockets(port, counters, 60, stack)
        for index, sock in enumerate(sockets):
            head = (f"GET {CANARY_PATH}&short={index} HTTP/1.1\r\nHost: {host}\r\n"
                    f"X-Exhaustion-Id: short-slow-header-{index}\r\n").encode()
            if _send_bytes(sock, head):
                counters.add(0, len(head))
            else:
                counters.add_error(len(head))
        time.sleep(max(0.0, duration))
    return counters.summary()


def run_short_slow_body(port: int, host: str, duration: float) -> dict:
    """Short-mode slow-body stream: partial declared-length bodies trickled briefly."""
    counters = _Counters()
    with contextlib.ExitStack() as stack:
        sockets = _open_short_sockets(port, counters, 8, stack)
        alive: list[socket.socket] = []
        for index, sock in enumerate(sockets):
            head = (f"POST /resource-exhaustion/slow-body?short={index} HTTP/1.1\r\n"
                    f"Host: {host}\r\nX-Exhaustion-Id: short-slow-body-{index}\r\n"
                    "Content-Type: text/plain\r\nContent-Length: 1000000\r\n\r\n").encode()
            first = head + b"a" * 10
            if _send_bytes(sock, first):
                counters.add(0, len(first))
                alive.append(sock)
            else:
                counters.add_error(len(first))
        deadline = time.monotonic() + max(0.0, duration)
        while time.monotonic() < deadline and alive:
            for sock in list(alive):
                if _send_bytes(sock, b"a" * 10):
                    counters.note_bytes(10)
                else:
                    alive.remove(sock)
            time.sleep(0.1)
    return counters.summary()


def run_case_once(case) -> dict:
    """Run one #400 case attack and return its observation dictionary."""
    observation = case.attack()
    return observation if isinstance(observation, dict) else {"detail": str(observation)}


def _merge_observation(total: dict, observed: dict) -> None:
    """Merge one attack observation into aggregate attacker totals."""
    total["requests"] += int(observed.get("requests") or 0)
    total["bytes_sent"] += int(observed.get("bytes_sent") or 0)
    total["rounds"] += 1
    statuses = observed.get("observation", {}).get("statuses") or {}
    for status, count in statuses.items():
        total["statuses"][str(status)] = total["statuses"].get(str(status), 0) + int(count)
    if observed.get("verdict") == "finding":
        total["findings"].append(str(observed.get("detail", "case finding")))


def run_cases_repeatedly(cases: list, stop: threading.Event, duration: float | None) -> dict:
    """Call #400 case attacks repeatedly until the deadline or stop event."""
    total = {"requests": 0, "bytes_sent": 0, "rounds": 0, "statuses": {}, "findings": []}
    deadline = time.monotonic() + duration if duration is not None else None
    while not stop.is_set() and (deadline is None or time.monotonic() < deadline):
        for case in cases:
            if stop.is_set() or (deadline is not None and time.monotonic() >= deadline):
                break
            _merge_observation(total, run_case_once(case))
    return total
