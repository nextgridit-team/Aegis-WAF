"""Shared plumbing for the flood test harness (issue #918).

tests/flood-test.py extends the resource-exhaustion harness from #400: it
starts an isolated Compose project with two applications behind one Aegis
replica, floods the attacked application, and measures what normal visitors
of both applications see while it runs. This module holds the stack fixture,
the HTTPS management session, the MCP client, metric sampling, and the
concurrent probes for visitors, a canary request and the control plane
(dashboard, API and MCP).
"""

import collections
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.request

import resource_exhaustion_lib as rx

ATTACKED_HOST = "flood-attacked.example.com"
OTHER_HOST = "flood-other.example.com"
VISITOR_PATH = "/flood/visitor?status=ok"
COSTLY_PATH = "/flood/costly"
MCP_PROTOCOL_VERSION = "2025-06-18"
MGMT_PORT = 9090
EXTRA_METRIC_NAMES = rx.METRIC_NAMES + (
    "aegis_access_logs_dropped",
    "aegis_access_events_generated",
    "aegis_database_size_bytes",
)
SAMPLE_INTERVAL = 0.25
OPEN_CONNECTION_INTERVAL = 0.5
IPV4_FLOOD_BLOCKS = (("192.0.2", 250), ("198.51.100", 250), ("203.0.113", 100))


class DocAddressPool:
    """Hands out distinct client addresses from the documentation IP ranges."""

    def __init__(self, family: str) -> None:
        if family not in ("ipv4", "ipv6"):
            raise ValueError("family must be ipv4 or ipv6")
        self.family = family
        self._next = 0
        self._limit = sum(count for _, count in IPV4_FLOOD_BLOCKS) if family == "ipv4" else 65536

    def at(self, index: int) -> str:
        """Return the documentation address at one pool index."""
        if index < 0 or index >= self._limit:
            raise ValueError("address pool index out of range")
        if self.family == "ipv6":
            return f"2001:db8:1::{index + 1:x}"
        offset = index
        for network, count in IPV4_FLOOD_BLOCKS:
            if offset < count:
                return f"{network}.{offset + 1}"
            offset -= count
        raise ValueError("address pool index out of range")

    def take(self, count: int) -> list[str]:
        """Return count distinct addresses and advance the pool."""
        if count < 1:
            raise ValueError("count must be positive")
        if self._next + count > self._limit:
            raise ValueError("address pool exhausted")
        addresses = [self.at(index) for index in range(self._next, self._next + count)]
        self._next += count
        return addresses


def parse_metrics_extended(text: str) -> dict[str, float]:
    """Extract the named process, runtime and Aegis loss gauges from Prometheus text."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[0] in EXTRA_METRIC_NAMES:
            try:
                out[fields[0]] = float(fields[1])
            except ValueError:
                continue
    return out


def count_open_connections(proc_net_text: str) -> dict[str, int]:
    """Count open non-listening TCP sockets from /proc/net/tcp and /proc/net/tcp6 text."""
    established = 0
    total = 0
    for line in proc_net_text.splitlines():
        fields = line.split()
        index = fields[0].rstrip(":") if fields else ""
        if len(fields) < 4 or not index.isdigit():
            continue
        state = fields[3].upper()
        if state in ("0A", "06", "07"):
            continue
        total += 1
        if state == "01":
            established += 1
    return {"established": established, "open": total}


def create_agent_key(stack, api, scopes: list[str]) -> dict:
    """Enable agent access and create one MCP key bound to the project's network subnet."""
    network = json.loads(rx.run_command(
        ["docker", "network", "inspect", f"{stack.project}_default"], timeout=60))[0]
    subnet = network["IPAM"]["Config"][0]["Subnet"]
    source = api.request("POST", "/api/address-objects",
                         {"name": "Flood test agent source", "value": subnet})
    api.request("PUT", "/api/agent-access", {"enabled": True})
    return api.request("POST", "/api/agent-keys", {
        "name": "Flood test agent", "scopes": scopes,
        "allowed_addresses": {"object_ids": [source["id"]], "group_ids": []},
        "expires_in_days": 1}, expected=201)


class FloodStack(rx.Stack):
    """Resource-exhaustion stack with automatic HTTPS management for MCP probes."""

    def write_fixture(self) -> None:
        """Add MANAGEMENT_TLS=auto to the base stack fixture."""
        super().write_fixture()
        overlay = self.temp / "override.json"
        data = json.loads(overlay.read_text(encoding="utf-8"))
        data["services"]["app"]["environment"] = {"MANAGEMENT_TLS": "auto"}
        overlay.write_text(json.dumps(data), encoding="utf-8")

    def db_stats(self) -> dict[str, int]:
        """Return database size in bytes and the stored access-log row count."""
        output = rx.run_command([
            "docker", "exec", self.container("db"), "psql", "-U", "aegis_waf",
            "-d", "aegis_waf", "-tAc",
            "SELECT pg_database_size(current_database()), (SELECT count(*) FROM access_logs)"],
            timeout=30)
        fields = output.strip().split("|")
        if len(fields) != 2:
            raise RuntimeError(f"unexpected database statistics answer: {output[:120]!r}")
        return {"database_bytes": int(fields[0]), "access_rows": int(fields[1])}

    def open_connections(self) -> dict[str, int]:
        """Sample the app container's TCP table for established and open connections."""
        output = rx.run_command([
            "docker", "exec", self.container("app"), "sh", "-c",
            "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"], timeout=30)
        return count_open_connections(output)


@contextlib.contextmanager
def open_flood_stack(image: str):
    """Yield a started FloodStack (db, upstream, app) and always tear it down."""
    project = "aegis-flood-" + os.urandom(4).hex()
    with tempfile.TemporaryDirectory(prefix="aegis-flood-") as temp:
        stack = FloodStack(project, Path(temp), image)
        try:
            stack.write_fixture()
            stack.dc("config", "--quiet", timeout=60)
            stack.dc("up", "--no-build", "--wait", "--wait-timeout", "240", "db", "upstream", "app")
            yield stack
        finally:
            stack.close()


class FloodManagementAPI(rx.ManagementAPI):
    """Administrator session against a replica's HTTPS management listener."""

    def __init__(self, stack, service: str = "app") -> None:
        super().__init__(stack, service)
        self.context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.context),
            urllib.request.HTTPCookieProcessor(self.jar))
        self.base = f"https://127.0.0.1:{stack.port(service, MGMT_PORT)}"

    def request(self, method: str, path: str, body=None, expected: int = 200,
                service: str | None = None, timeout: int = 30):
        """Call one JSON management route over HTTPS; raise when the status is not expected."""
        target = service or self.service
        payload = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"https://127.0.0.1:{self.stack.port(target, MGMT_PORT)}{path}", data=payload,
            method=method, headers={"Content-Type": "application/json",
                                    "X-Requested-With": "aegis-waf",
                                    "X-CSRF-Token": self.csrf})
        try:
            response = self.opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        with contextlib.closing(response):
            raw = response.read()
            if response.status != expected:
                raise AssertionError(
                    f"{method} {path}: HTTP {response.status}, expected {expected} — {raw[:300]!r}")
            return json.loads(raw) if raw else None

    def metrics(self, service: str | None = None) -> dict[str, float]:
        """Scrape the replica's Prometheus endpoint over HTTPS with extended gauges."""
        target = service or self.service
        url = f"https://127.0.0.1:{self.stack.port(target, MGMT_PORT)}/api/metrics"
        with contextlib.closing(self.opener.open(
                urllib.request.Request(url), timeout=15)) as response:
            return parse_metrics_extended(response.read().decode("utf-8", "replace"))

    def dashboard_probe(self) -> tuple[int, str, int]:
        """Load the dashboard entry document and return status, content type and byte count."""
        req = urllib.request.Request(self.base + "/")
        with contextlib.closing(self.opener.open(req, timeout=15)) as response:
            body = response.read()
            return response.status, response.headers.get("Content-Type", ""), len(body)


class MCPClient:
    """Minimal stateless JSON-RPC client for the /mcp management endpoint."""

    def __init__(self, url: str, key: str, context: ssl.SSLContext) -> None:
        self.url = url
        self.key = key
        self.context = context
        self.counter = 0

    def _post(self, payload: dict) -> dict:
        """POST one JSON-RPC message and return the reply object."""
        req = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "Authorization": f"Bearer {self.key}",
                     "MCP-Protocol-Version": MCP_PROTOCOL_VERSION})
        with urllib.request.urlopen(req, timeout=10, context=self.context) as response:
            body = response.read().decode()
            content_type = response.headers.get("Content-Type", "")
        if "text/event-stream" in content_type:
            events = [json.loads(line[5:]) for line in body.splitlines() if line.startswith("data: ")]
            replies = [event for event in events if "id" in event]
            if replies:
                return replies[-1]
        return json.loads(body)

    def call_tool(self, tool: str, arguments: dict | None = None) -> str:
        """Call one MCP tool and return its joined text content."""
        self.counter += 1
        payload = {"jsonrpc": "2.0", "id": self.counter, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments or {}}}
        reply = self._post(payload)
        if reply.get("error"):
            raise RuntimeError(f"MCP {tool}: {reply['error']}")
        result = reply.get("result") or {}
        text = "".join(block.get("text", "") for block in result.get("content") or [])
        if result.get("isError"):
            raise RuntimeError(f"MCP tool {tool} failed: {text[:200]}")
        return text

    def clear(self) -> None:
        """Drop the bearer key reference once the client is no longer needed."""
        self.key = ""


class SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a loopback port whose TLS server name is the application host."""

    def __init__(self, host: str, port: int, sni: str, context: ssl.SSLContext,
                 timeout: float = 5.0) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._sni = sni

    def connect(self) -> None:
        """Open the TCP connection to the published port and wrap it with SNI."""
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)


class FloodConnection:
    """HTTP/1.1 connection to one application's published port, keep-alive or fresh."""

    def __init__(self, port: int, scheme: str, host: str, timeout: float = 5.0) -> None:
        if scheme not in ("http", "https"):
            raise ValueError("scheme must be http or https")
        self.port = port
        self.scheme = scheme
        self.host = host
        self.timeout = timeout
        self.conn: http.client.HTTPConnection | None = None

    def _new(self) -> http.client.HTTPConnection:
        """Build one unconnected HTTP or HTTPS client for this application."""
        if self.scheme == "https":
            return SNIHTTPSConnection("127.0.0.1", self.port, self.host,
                                      rx.tls_context(), timeout=self.timeout)
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)

    def request(self, method: str, path: str, headers: dict, body: bytes | None = None,
                fresh: bool = False) -> tuple[int, bytes]:
        """Send one request, reconnecting when asked, then return its status and body."""
        if fresh or self.conn is None:
            self.close()
            self.conn = self._new()
        try:
            self.conn.request(method, path, body=body, headers=headers)
            response = self.conn.getresponse()
            data = response.read()
            if response.will_close or headers.get("Connection") == "close":
                self.close()
            return response.status, data
        except (OSError, http.client.HTTPException):
            self.close()
            raise

    def close(self) -> None:
        """Close the connection if it is open."""
        if self.conn is not None:
            try:
                self.conn.close()
            finally:
                self.conn = None


class VisitorProbe(threading.Thread):
    """Normal-visitor probe for one application while a flood runs."""

    def __init__(self, app, host: str, scheme: str, identity: str,
                 interval: float = 0.2, timeout: float = 5.0) -> None:
        super().__init__(daemon=True)
        self.app = app
        self.host = host
        self.scheme = scheme
        self.identity = identity
        self.interval = interval
        self.timeout = timeout
        self.latencies: list[float] = []
        self.ok_latencies: list[float] = []
        self.statuses: dict[int, int] = {}
        self.errors = 0
        self.error_kinds: collections.Counter[str] = collections.Counter()
        self._stop = threading.Event()
        self._done = threading.Event()

    def run(self) -> None:
        """Send legitimate GETs until stop() is called."""
        port = self.app.https_port if self.scheme == "https" else self.app.http_port
        client = FloodConnection(port, self.scheme, self.host, timeout=self.timeout)
        headers = {"Host": self.host, "User-Agent": "Aegis-flood-visitor/1.0",
                   "Accept": "text/plain", "X-Forwarded-For": self.identity,
                   "Connection": "keep-alive"}
        try:
            for _ in range(200000):
                started = time.perf_counter()
                try:
                    status, _ = client.request("GET", VISITOR_PATH, headers)
                    elapsed = (time.perf_counter() - started) * 1000
                    self.latencies.append(elapsed)
                    self.statuses[status] = self.statuses.get(status, 0) + 1
                    if status == 200:
                        self.ok_latencies.append(elapsed)
                except (OSError, http.client.HTTPException) as error:
                    self.errors += 1
                    self.error_kinds[type(error).__name__] += 1
                if self._stop.wait(self.interval):
                    break
        finally:
            client.close()
            self._done.set()

    def stop(self) -> None:
        """Ask the probe to finish and wait for its thread to exit."""
        self._stop.set()
        self._done.wait(timeout=10)

    def summary(self) -> dict:
        """Return request counts, statuses, errors and wait-time percentiles."""
        sent = len(self.latencies) + self.errors
        ordered = sorted(self.latencies)
        ok = self.statuses.get(200, 0)
        return {
            "requests": sent,
            "ok": ok,
            "ok_ratio": round(ok / sent, 3) if sent else 0.0,
            "statuses": {str(key): value for key, value in sorted(self.statuses.items())},
            "errors": self.errors,
            "error_kinds": dict(self.error_kinds.most_common(3)),
            "p50_ms": rx.percentile(ordered, 0.50),
            "p95_ms": rx.percentile(ordered, 0.95),
            "p99_ms": rx.percentile(ordered, 0.99),
            "max_ms": rx.percentile(ordered, 1.0),
        }


def merge_visitor_probes(probes: list[VisitorProbe]) -> dict:
    """Combine several visitor probes into one request-count and wait-time summary."""
    latencies = sorted(value for probe in probes for value in probe.latencies)
    statuses: collections.Counter[int] = collections.Counter()
    errors = 0
    error_kinds: collections.Counter[str] = collections.Counter()
    for probe in probes:
        statuses.update(probe.statuses)
        errors += probe.errors
        error_kinds.update(probe.error_kinds)
    sent = len(latencies) + errors
    ok = statuses.get(200, 0)
    return {
        "requests": sent,
        "ok": ok,
        "ok_ratio": round(ok / sent, 3) if sent else 0.0,
        "statuses": {str(key): value for key, value in sorted(statuses.items())},
        "errors": errors,
        "error_kinds": dict(error_kinds.most_common(3)),
        "p50_ms": rx.percentile(latencies, 0.50),
        "p95_ms": rx.percentile(latencies, 0.95),
        "p99_ms": rx.percentile(latencies, 0.99),
        "max_ms": rx.percentile(latencies, 1.0),
    }


class CanaryProbe(threading.Thread):
    """Sends the CRS canary request from a fresh identity during a flood."""

    def __init__(self, app, host: str, scheme: str, identity: str,
                 interval: float = 0.5, timeout: float = 5.0) -> None:
        super().__init__(daemon=True)
        self.app = app
        self.host = host
        self.scheme = scheme
        self.identity = identity
        self.interval = interval
        self.timeout = timeout
        self.statuses: dict[int, int] = {}
        self.errors = 0
        self._stop = threading.Event()
        self._done = threading.Event()

    def run(self) -> None:
        """Send the canary shape until stop() is called."""
        port = self.app.https_port if self.scheme == "https" else self.app.http_port
        client = FloodConnection(port, self.scheme, self.host, timeout=self.timeout)
        headers = {"Host": self.host, "User-Agent": "Aegis-flood-canary/1.0",
                   "Accept": "*/*", "X-Forwarded-For": self.identity,
                   "X-Exhaustion-Canary": rx.CANARY_MARKER, "X-Exhaustion-Id": "flood-canary"}
        try:
            for _ in range(100000):
                try:
                    status, _ = client.request("GET", rx.CANARY_PATH, headers)
                    self.statuses[status] = self.statuses.get(status, 0) + 1
                except (OSError, http.client.HTTPException):
                    self.errors += 1
                if self._stop.wait(self.interval):
                    break
        finally:
            client.close()
            self._done.set()

    def stop(self) -> None:
        """Ask the probe to finish and wait for its thread to exit."""
        self._stop.set()
        self._done.wait(timeout=10)

    def summary(self) -> dict:
        """Return canary response statuses and transport errors."""
        return {"attempts": sum(self.statuses.values()) + self.errors,
                "statuses": {str(key): value for key, value in sorted(self.statuses.items())},
                "errors": self.errors,
                "leaked_status_200": self.statuses.get(200, 0)}


class ControlPlaneProbe(threading.Thread):
    """Probes the dashboard, management API and MCP while a flood runs."""

    def __init__(self, api: FloodManagementAPI, mcp: MCPClient, interval: float = 0.5) -> None:
        super().__init__(daemon=True)
        self.api = api
        self.mcp = mcp
        self.interval = interval
        self._stop = threading.Event()
        self._done = threading.Event()
        self.attempts: collections.Counter[str] = collections.Counter()
        self.failures: collections.Counter[str] = collections.Counter()
        self.statuses: dict[str, dict[int, int]] = {"dashboard": {}, "api": {}, "mcp": {}}
        self.error_kinds: collections.Counter[str] = collections.Counter()
        self.latencies: dict[str, list[float]] = {"dashboard": [], "api": [], "mcp": []}

    def _failed(self, kind: str, error: Exception) -> None:
        """Record one failed control-plane probe with a bounded error class."""
        self.failures[kind] += 1
        text = str(error)
        if isinstance(error, urllib.error.HTTPError):
            text = f"HTTP {error.code}"
        self.error_kinds[f"{kind}:{type(error).__name__}:{text[:80]}"] += 1

    def _dashboard(self) -> None:
        """Probe the dashboard entry document."""
        started = time.perf_counter()
        try:
            status, content_type, _ = self.api.dashboard_probe()
        except (OSError, urllib.error.URLError, http.client.HTTPException) as error:
            self._failed("dashboard", error)
            return
        self.latencies["dashboard"].append((time.perf_counter() - started) * 1000)
        self.statuses["dashboard"][status] = self.statuses["dashboard"].get(status, 0) + 1
        if status != 200 or "text/html" not in content_type:
            self._failed("dashboard", RuntimeError(f"unexpected dashboard answer {status} {content_type}"))

    def _api_status(self) -> None:
        """Probe the authenticated status route."""
        started = time.perf_counter()
        try:
            self.api.request("GET", "/api/status")
        except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
            self._failed("api", error)
            return
        self.latencies["api"].append((time.perf_counter() - started) * 1000)

    def _mcp_identity(self) -> None:
        """Probe one MCP tool call."""
        started = time.perf_counter()
        try:
            self.mcp.call_tool("get_agent_identity", {})
        except (OSError, urllib.error.URLError, RuntimeError, ValueError) as error:
            self._failed("mcp", error)
            return
        self.latencies["mcp"].append((time.perf_counter() - started) * 1000)

    def run(self) -> None:
        """Run one dashboard, API and MCP probe every interval until stopped."""
        try:
            for _ in range(100000):
                for kind, probe in (("dashboard", self._dashboard), ("api", self._api_status),
                                    ("mcp", self._mcp_identity)):
                    self.attempts[kind] += 1
                    probe()
                if self._stop.wait(self.interval):
                    break
        finally:
            self._done.set()

    def stop(self) -> None:
        """Ask the probe to finish and wait for its thread to exit."""
        self._stop.set()
        self._done.wait(timeout=15)

    def summary(self) -> dict:
        """Return per-surface attempts, failures, latency percentiles and error classes."""
        out = {}
        for kind in ("dashboard", "api", "mcp"):
            latencies = sorted(self.latencies[kind])
            out[kind] = {
                "attempts": self.attempts[kind],
                "failures": self.failures[kind],
                "p50_ms": rx.percentile(latencies, 0.50),
                "p95_ms": rx.percentile(latencies, 0.95),
                "max_ms": rx.percentile(latencies, 1.0),
            }
        out["failures_total"] = sum(self.failures.values())
        out["error_kinds"] = dict(self.error_kinds.most_common(5))
        return out


class MetricSampler(threading.Thread):
    """Polls the replica's metrics until stopped, keeping every sample with its time."""

    def __init__(self, api: FloodManagementAPI, service: str = "app",
                 interval: float = SAMPLE_INTERVAL) -> None:
        super().__init__(daemon=True)
        self.api = api
        self.service = service
        self.interval = interval
        self.samples: list[tuple[float, dict[str, float]]] = []
        self.error = ""
        self._stop = threading.Event()
        self._done = threading.Event()

    def run(self) -> None:
        """Sample until stop() is called or scraping fails."""
        try:
            while not self._stop.wait(self.interval):
                try:
                    self.samples.append((time.monotonic(), self.api.metrics(self.service)))
                except (OSError, urllib.error.URLError, AssertionError,
                        http.client.HTTPException) as error:
                    self.error = str(error)[:160]
                    break
        finally:
            self._done.set()

    def stop(self) -> None:
        """Ask the sampler to finish and wait for its thread to exit."""
        self._stop.set()
        self._done.wait(timeout=10)


class ConnectionSampler(threading.Thread):
    """Samples the application container's TCP table until stopped."""

    def __init__(self, stack: FloodStack, interval: float = OPEN_CONNECTION_INTERVAL) -> None:
        super().__init__(daemon=True)
        self.stack = stack
        self.interval = interval
        self.peak_established = 0
        self.peak_open = 0
        self.samples = 0
        self.error = ""
        self._stop = threading.Event()
        self._done = threading.Event()

    def run(self) -> None:
        """Sample the TCP table at the configured interval."""
        try:
            while not self._stop.wait(self.interval):
                try:
                    counts = self.stack.open_connections()
                except (OSError, RuntimeError) as error:
                    self.error = str(error)[:160]
                    break
                self.samples += 1
                self.peak_established = max(self.peak_established, counts["established"])
                self.peak_open = max(self.peak_open, counts["open"])
        finally:
            self._done.set()

    def stop(self) -> None:
        """Ask the sampler to finish and wait for its thread to exit."""
        self._stop.set()
        self._done.wait(timeout=10)


def measure_recovery(app, host: str, identity: str, scheme: str = "http",
                     timeout_seconds: float = 30.0) -> dict:
    """Time how long a fresh visitor needs to get three consecutive 200s after a flood."""
    port = app.https_port if scheme == "https" else app.http_port
    client = FloodConnection(port, scheme, host, timeout=5.0)
    headers = {"Host": host, "User-Agent": "Aegis-flood-recovery/1.0",
               "Accept": "text/plain", "X-Forwarded-For": identity,
               "Connection": "keep-alive"}
    started = time.monotonic()
    consecutive = 0
    first_ok = None
    statuses: dict[int, int] = {}
    errors = 0
    recovered = None
    try:
        while time.monotonic() - started < timeout_seconds:
            try:
                status, _ = client.request("GET", VISITOR_PATH, headers)
                statuses[status] = statuses.get(status, 0) + 1
                if status == 200:
                    elapsed = time.monotonic() - started
                    if first_ok is None:
                        first_ok = elapsed
                    consecutive += 1
                    if consecutive >= 3:
                        recovered = elapsed
                        break
                else:
                    consecutive = 0
            except (OSError, http.client.HTTPException):
                errors += 1
                consecutive = 0
            time.sleep(0.1)
    finally:
        client.close()
    return {
        "recovered": recovered is not None,
        "recovery_s": round(recovered if recovered is not None else timeout_seconds, 3),
        "first_ok_s": round(first_ok, 3) if first_ok is not None else None,
        "statuses": {str(key): value for key, value in sorted(statuses.items())},
        "errors": errors,
    }
