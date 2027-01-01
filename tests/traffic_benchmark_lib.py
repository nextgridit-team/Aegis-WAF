"""Shared plumbing for the traffic benchmark harness (issue #1253).

The harness builds one isolated Compose project (PostgreSQL, a fixture upstream
and one Aegis replica), then measures two workloads:

- inspection-heavy legitimate requests across bundled, custom, community and
  API-contract configurations with response inspection on;
- normal visitors from the four canonical shapes while hostile traffic attacks
  the same application, reporting visitor outcomes, recovery, Aegis resources
  and attacker cost.

This module holds the stack fixture, metric parsing, policy-variant helpers,
the normal-visitor/canary streams, the metric sampler and the pure report
calculations. It contacts only the Compose project's loopback ports and its
own network, uses documentation hostnames and IP ranges, and removes only what
it started.
"""

from __future__ import annotations

import collections
import contextlib
import copy
import http.client
import json
import math
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.request

import normal_requests
import resource_exhaustion_lib as rx
import resource_exhaustion_state as state

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_SCRIPT = ROOT / "tests" / "traffic_benchmark_upstream.cjs"
INSPECTION_VARIANTS = ("bundled", "custom", "community", "contract", "all")
VARIANT_HOSTS = {
    "bundled": "benchmark-bundled.example.com",
    "custom": "benchmark-custom.example.com",
    "community": "benchmark-community.example.com",
    "contract": "benchmark-contract.example.com",
    "all": "benchmark-all.example.com",
}
HOSTILE_HOST = normal_requests.HOST
CUSTOM_RULES_PER_VARIANT = 100
CUSTOM_RULES_SHORT = 4
EXPECTED_VISITOR_BYTES = normal_requests.EXPECTED_VISITOR_BODY.encode("utf-8")
RESERVATION_METRIC = "aegis_inspection_reservations_in_use"
ALLOC_TOTAL_METRIC = "go_memstats_alloc_bytes_total"
METRIC_NAMES = rx.METRIC_NAMES + (
    ALLOC_TOTAL_METRIC, RESERVATION_METRIC, "aegis_open_connections",
    "aegis_connection_limit", "aegis_connection_limit_per_address",
)
_METRIC_LINE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+(\S+)$")
_METRIC_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"')
VISITOR_SHAPES = normal_requests.WORKLOADS
VISITOR_IPS = {
    "tiny_get": "198.51.100.21",
    "page_get": "198.51.100.22",
    "login_form": "198.51.100.23",
    "json_order": "198.51.100.24",
}
CANARY_IDENTITY = "203.0.113.250"


def parse_metrics(text: str) -> dict[str, float]:
    """Extract the process, allocation, reservation and admission gauges."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        match = _METRIC_LINE.match(line.strip())
        if match is None:
            continue
        name, labels_text, value_text = match.group(1), match.group(2), match.group(3)
        try:
            value = float(value_text)
        except ValueError:
            continue
        if labels_text is None:
            if name in METRIC_NAMES:
                out[name] = value
        elif name == "aegis_connections_refused_total":
            labels = dict(_METRIC_LABEL.findall(labels_text))
            reason = labels.get("reason")
            if reason:
                out[f"connections_refused_{reason}"] = value
    return out


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile of a non-empty sorted or unsorted list."""
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, max(0, math.ceil(len(ordered) * fraction) - 1))
    return round(ordered[index], 3)


def _phase_records(records: list[dict], phase: str) -> list[dict]:
    """Return the records tagged with one measurement phase."""
    return [record for record in records if record["phase"] == phase]


def _status_counts(selected: list[dict]) -> dict[str, int]:
    """Return status-code counts for selected records."""
    counts: collections.Counter[str] = collections.Counter(
        str(record.get("status", 0)) for record in selected)
    return dict(sorted(counts.items()))


def summarize_records(records: list[dict], phase: str) -> dict:
    """Summarize visitor or canary records tagged with one phase."""
    selected = _phase_records(records, phase)
    latencies = [float(record["latency_ms"]) for record in selected
                 if record.get("latency_ms") is not None]
    correct = sum(1 for record in selected if record.get("correct"))
    errors = sum(1 for record in selected if record.get("error"))
    return {
        "requests": len(selected),
        "correct": correct,
        "correct_ratio": round(correct / len(selected), 4) if selected else 0.0,
        "errors": errors,
        "statuses": _status_counts(selected),
        "p50_ms": percentile(latencies, 0.50),
        "p99_ms": percentile(latencies, 0.99),
        "max_ms": percentile(latencies, 1.0),
    }


def recovery_summary(records: list[dict], phase: str, stop_time: float, ceiling_ms: float,
                     consecutive: int = 5) -> dict:
    """Find when consecutive correct visitor answers returned under the ceiling."""
    if consecutive < 1:
        raise ValueError("consecutive must be positive")
    after = sorted((record for record in records
                    if record["phase"] == phase and float(record["start"]) >= stop_time),
                   key=lambda record: float(record["start"]))
    run = 0
    for record in after:
        if record.get("correct") and float(record["latency_ms"]) <= ceiling_ms:
            run += 1
            if run >= consecutive:
                return {"recovered": True, "seconds": round(float(record["end"]) - stop_time, 3)}
        else:
            run = 0
    return {"recovered": False, "seconds": None, "seen": len(after)}


def normal_ceiling_ms(baseline: dict) -> float:
    """Latency ceiling counted as normal after an attack, from the baseline."""
    p50 = float(baseline.get("p50_ms", 0.0))
    p99 = float(baseline.get("p99_ms", 0.0))
    return round(max(p99 * 1.5, p50 * 2.0, 10.0), 3)


class BenchmarkStack(rx.Stack):
    """Resource-exhaustion stack with the traffic-benchmark upstream fixture."""

    def write_fixture(self) -> None:
        """Start from the base fixture and swap in our upstream script."""
        super().write_fixture()
        script = self.temp / "traffic_benchmark_upstream.cjs"
        shutil.copyfile(UPSTREAM_SCRIPT, script)
        script.chmod(0o644)
        overlay = self.temp / "override.json"
        data = json.loads(overlay.read_text(encoding="utf-8"))
        upstream = data["services"]["upstream"]
        upstream["command"] = ["/echo/traffic_benchmark_upstream.cjs"]
        upstream["volumes"] = [f"{script}:/echo/traffic_benchmark_upstream.cjs:ro"]
        overlay.write_text(json.dumps(data), encoding="utf-8")

    def upstream_entries(self) -> list[dict]:
        """Parse the upstream fixture's marked request log lines."""
        entries = []
        for line in self.logs("upstream").splitlines():
            text = line.strip()
            if not text.startswith("{"):
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            if "benchmark_id" in entry or entry.get("canary"):
                entries.append(entry)
        return entries

    def canary_count(self) -> int:
        """Count upstream requests that carried the CRS canary marker."""
        return sum(1 for entry in self.upstream_entries() if entry.get("canary"))


@contextlib.contextmanager
def open_benchmark_stack(image: str):
    """Yield a started benchmark Stack and always remove what it started."""
    project = "aegis-traffic-" + os.urandom(4).hex()
    with tempfile.TemporaryDirectory(prefix="aegis-traffic-") as temp:
        stack = BenchmarkStack(project, Path(temp), image)
        try:
            stack.write_fixture()
            stack.dc("config", "--quiet", timeout=60)
            stack.dc("up", "--no-build", "--wait", "--wait-timeout", "180", "db", "upstream", "app")
            yield stack
        finally:
            stack.close()


class BenchmarkAPI(rx.ManagementAPI):
    """Administrator session whose metrics scrape reads every benchmark gauge."""

    def metrics(self, service: str | None = None) -> dict[str, float]:
        """Scrape the replica's Prometheus endpoint with the extended parser."""
        target = service or self.service
        url = f"http://127.0.0.1:{self.stack.port(target, 9090)}/api/metrics"
        with contextlib.closing(self.opener.open(urllib.request.Request(url), timeout=15)) as response:
            return parse_metrics(response.read().decode("utf-8", "replace"))


def docker_subnet(stack: rx.Stack) -> str:
    """Return the Compose project network's IPv4 subnet for trusted proxies."""
    network = json.loads(rx.run_command(
        ["docker", "network", "inspect", f"{stack.project}_default"], timeout=60))[0]
    subnets = network.get("IPAM", {}).get("Config", [])
    for item in subnets:
        if item.get("Family", "ipv4") in ("ipv4", "IPv4") and item.get("Subnet"):
            return str(item["Subnet"])
    raise RuntimeError("the test network has no IPv4 subnet")


def upload_certificate(api: BenchmarkAPI, hosts: list[str], directory: Path) -> int:
    """Generate one certificate covering every benchmark host and upload it."""
    directory.mkdir(parents=True, exist_ok=True)
    certificate, key = rx.self_signed_files(hosts, directory)
    response = api.request("POST", "/api/certificates", {
        "name": "Traffic benchmark", "chain_pem": certificate.read_text(encoding="utf-8"),
        "private_key_pem": key.read_text(encoding="utf-8")})
    return int(response["id"])


def create_site(api: BenchmarkAPI, name: str, hosts: list[str], certificate_id: int) -> int:
    """Create one benchmark application with no starting policy assignment."""
    response = api.request("POST", "/api/sites", {
        "initial_policy_id": 0, "name": name, "hostnames": hosts,
        "upstream": "http://upstream:8000", "certificate_id": certificate_id,
        "redirect_https": False, "preserve_host": True, "enabled": True})
    return int(response["id"])


def configure_protection(api: BenchmarkAPI, site_id: int, trusted_cidrs: list[str]) -> None:
    """Give the site high flood budgets and trusted proxy identity resolution."""
    api.request("PUT", f"/api/protection-settings/{site_id}", {
        "mode": "block", "requests_per_second": 100000, "burst": 100000,
        "site_requests_per_second": 1000000, "site_burst": 1000000, "bot_mode": "off",
        "trusted_proxies": list(trusted_cidrs), "client_ip_header": "x-forwarded-for",
    })


DEFAULT_POLICY_RULE_LIMIT = 100
DEFAULT_COMMUNITY_SELECTION = "recommended"


def _follow_problem(follow_rules: int, rule_limit: int) -> str:
    """Return why a following community policy cannot be built, or an empty string."""
    if follow_rules <= 0:
        return "no community mitigations are available to follow"
    if follow_rules > rule_limit:
        return (f"a following policy resolves {follow_rules} community rules, "
                f"above the policy rule limit of {rule_limit}")
    return ""


def _custom_rule_count(short: bool) -> int:
    """Return the custom rule count of the custom variant."""
    if short:
        return CUSTOM_RULES_SHORT
    return CUSTOM_RULES_PER_VARIANT


def _all_variant_problems(contract_import: bool, follow_rules: int, follow_problem: str,
                          all_custom: int, rule_limit: int) -> list[str]:
    """Return why the combined community-and-custom inspector variant cannot run."""
    problems: list[str] = []
    if not contract_import:
        problems.append("the image does not support importing an API contract")
    if follow_problem:
        problems.append(follow_problem)
    elif follow_rules + all_custom > rule_limit:
        problems.append(f"a following policy resolves {follow_rules} community rules; "
                        f"adding {all_custom} custom rules exceeds the policy rule limit of {rule_limit}")
    return problems


def _omit_variant(variants: list[str], left_out: list[dict], variant: str, reason: str) -> None:
    """Remove one variant from the run plan and record why it was left out."""
    left_out.append({"part": f"inspection variant {variant}", "reason": reason})
    if variant in variants:
        variants.remove(variant)


def _community_selection(capabilities: dict) -> str:
    """Return the community selection value the shared input may send."""
    if capabilities.get("policy_selection", True):
        return DEFAULT_COMMUNITY_SELECTION
    return ""


def _all_custom_count(short: bool, rule_limit: int, follow_rules: int) -> int:
    """Return the custom rule count of the combined variant."""
    if short:
        return CUSTOM_RULES_SHORT
    return max(1, rule_limit - follow_rules)


def inspection_plan(capabilities: dict, short: bool) -> dict:
    """Decide which inspection variants two builds can run with the same input.

    A variant whose policy cannot be built on every image is left out; a
    left-out variant is listed and never counted as passed. The returned
    ``community_selection`` is the value the policy writer may send, or an
    empty string when the shared input must leave the field out.
    """
    rule_limit = int(capabilities.get("policy_rule_limit") or DEFAULT_POLICY_RULE_LIMIT)
    follow_rules = int(capabilities.get("community_follow_rules") or 0)
    selection = _community_selection(capabilities)
    contract_import = bool(capabilities.get("api_contract_import", True))
    variants = list(INSPECTION_VARIANTS)
    left_out: list[dict] = []
    custom_count = _custom_rule_count(short)
    if custom_count > rule_limit:
        _omit_variant(variants, left_out, "custom",
                      f"{custom_count} custom rules exceed the policy rule limit of {rule_limit}")
    follow_problem = _follow_problem(follow_rules, rule_limit)
    if follow_problem:
        _omit_variant(variants, left_out, "community", follow_problem)
    all_custom = _all_custom_count(short, rule_limit, follow_rules)
    all_problems = _all_variant_problems(contract_import, follow_rules, follow_problem,
                                         all_custom, rule_limit)
    if not contract_import:
        _omit_variant(variants, left_out, "contract",
                      "the image does not support importing an API contract")
    if all_problems:
        _omit_variant(variants, left_out, "all", "; ".join(all_problems))
    if follow_problem:
        left_out.append({"part": "hostile benchmark",
                         "reason": f"the hostile policy follows community mitigations: {follow_problem}"})
    return {"variants": variants,
            "custom_counts": {"custom": custom_count, "all": all_custom},
            "community_selection": selection, "hostile_supported": not follow_problem,
            "left_out": left_out}


def apply_policy_variant(baseline_view: dict, variant: str, custom_rule_ids: list[int],
                         community_selection: str = DEFAULT_COMMUNITY_SELECTION) -> dict:
    """Build the write-shaped policy spec for one benchmark configuration."""
    if variant not in INSPECTION_VARIANTS:
        raise ValueError(f"unknown benchmark policy variant {variant!r}")
    spec = copy.deepcopy(state.policy_write_spec(baseline_view))
    spec["name"] = f"Traffic benchmark {variant}"
    spec["description"] = "Traffic benchmark inspection-heavy policy"
    spec["mode"] = "block"
    spec["flood_enabled"] = True
    spec["requests_per_second"] = 100000
    spec["burst"] = 100000
    spec["site_requests_per_second"] = 1000000
    spec["site_burst"] = 1000000
    managed = dict(spec.get("managed_signatures") or {})
    managed["mode"] = "block"
    managed["response_mode"] = "block"
    managed["body_limit_bytes"] = 1 << 20
    managed["detection_pack"] = variant in ("community", "all")
    spec["managed_signatures"] = managed
    if variant in ("bundled", "custom", "contract"):
        spec["community_mitigations"] = {
            "enabled": False, "mode": "inherit", "update_mode": "pinned", "rule_ids": [],
        }
    else:
        community = dict(spec.get("community_mitigations") or {})
        community["enabled"] = True
        community.setdefault("mode", "inherit")
        community["update_mode"] = "follow"
        if community_selection:
            community["selection"] = community_selection
        else:
            community.pop("selection", None)
        community.pop("rules", None)
        spec["community_mitigations"] = community
    if variant in ("custom", "all"):
        if not custom_rule_ids:
            raise ValueError("custom variants need at least one custom rule")
        spec["groups"] = [{"name": "Benchmark custom rules", "path_prefix": "",
                           "methods": [], "rule_ids": list(custom_rule_ids)}]
    else:
        spec["groups"] = []
    return spec


def hostile_policy_spec(baseline_spec: dict,
                        community_selection: str = DEFAULT_COMMUNITY_SELECTION) -> dict:
    """Build the write-shaped policy for the hostile-traffic site."""
    spec = apply_policy_variant(baseline_spec, "bundled", [], community_selection)
    spec["name"] = "Traffic benchmark hostile"
    managed = dict(spec["managed_signatures"])
    managed["response_mode"] = "off"
    managed["detection_pack"] = True
    spec["managed_signatures"] = managed
    community = dict(state.policy_write_spec(baseline_spec).get("community_mitigations") or {})
    community["enabled"] = True
    community["mode"] = "inherit"
    community["update_mode"] = "follow"
    if community_selection:
        community["selection"] = community_selection
    else:
        community.pop("selection", None)
    spec["community_mitigations"] = community
    return spec


class NormalVisitorStream:
    """Steady stream of the four normal visitor shapes from their own addresses."""

    def __init__(self, port: int, host: str, interval: float = 0.05,
                 timeout: float = 3.0) -> None:
        self.port = port
        self.host = host
        self.interval = interval
        self.timeout = timeout
        self._phase = "idle"
        self._lock = threading.Lock()
        self._records: list[dict] = []
        self._stop = threading.Event()
        self._workers: list[threading.Thread] = []

    def set_phase(self, phase: str) -> None:
        """Tag requests started from now on with the measurement phase."""
        with self._lock:
            self._phase = phase

    def record(self, event: dict) -> None:
        """Append one completed visitor request record."""
        with self._lock:
            self._records.append(event)

    def records(self) -> list[dict]:
        """Return a snapshot copy of every recorded visitor request."""
        with self._lock:
            return list(self._records)

    def start(self) -> None:
        """Start one worker per canonical normal request shape."""
        for shape_name in VISITOR_SHAPES:
            worker = _VisitorWorker(self, normal_requests.by_name(shape_name),
                                    VISITOR_IPS[shape_name])
            worker.start()
            self._workers.append(worker)

    def stop(self) -> None:
        """Stop all visitor workers and wait briefly for them to exit."""
        self._stop.set()
        for worker in self._workers:
            worker.join(timeout=10)

    def summary(self, phase: str) -> dict:
        """Summarize visitor records for one phase."""
        return summarize_records(self.records(), phase)


class _VisitorWorker(threading.Thread):
    """One normal visitor sending its request shape on a keep-alive socket."""

    def __init__(self, stream: NormalVisitorStream, shape: normal_requests.NormalRequest,
                 client_ip: str) -> None:
        super().__init__(daemon=True)
        self.stream = stream
        self.shape = shape
        self.client_ip = client_ip
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        """Open a fresh keep-alive connection to the gateway."""
        return http.client.HTTPConnection("127.0.0.1", self.stream.port,
                                          timeout=self.stream.timeout)

    def _one(self) -> tuple[int, bool, str, float]:
        """Send one request and return status, correctness, error kind and latency."""
        started = time.perf_counter()
        status = 0
        correct = False
        error = ""
        if self._conn is None:
            self._conn = self._connect()
        try:
            headers = normal_requests.headers_for(self.shape, self.stream.host, self.client_ip)
            self._conn.request(self.shape.method, self.shape.target,
                               body=normal_requests.body_bytes(self.shape), headers=headers)
            response = self._conn.getresponse()
            body = response.read()
            status = response.status
            correct = status == 200 and body == EXPECTED_VISITOR_BYTES
            if response.will_close:
                self._conn.close()
                self._conn = None
        except (OSError, http.client.HTTPException) as failure:
            error = type(failure).__name__
            if self._conn is not None:
                self._conn.close()
                self._conn = None
        elapsed = (time.perf_counter() - started) * 1000
        return status, correct, error, elapsed

    def run(self) -> None:
        """Send the shape at a steady interval until the stream stops."""
        try:
            while not self.stream._stop.is_set():
                with self.stream._lock:
                    phase = self.stream._phase
                started = time.perf_counter()
                status, correct, error, elapsed = self._one()
                finished = time.perf_counter()
                self.stream.record({
                    "phase": phase, "shape": self.shape.name, "start": started, "end": finished,
                    "latency_ms": round(elapsed, 3), "status": status,
                    "correct": correct, "error": error,
                })
                wait = self.stream.interval - (finished - started)
                if wait > 0:
                    self.stream._stop.wait(wait)
        finally:
            if self._conn is not None:
                self._conn.close()


class CanaryStream(threading.Thread):
    """Periodic canary request proving Block-mode inspection stays active."""

    def __init__(self, port: int, host: str, interval: float = 0.5,
                 timeout: float = 3.0) -> None:
        super().__init__(daemon=True)
        self.port = port
        self.host = host
        self.interval = interval
        self.timeout = timeout
        self._phase = "idle"
        self._lock = threading.Lock()
        self._records: list[dict] = []
        self._stop_event = threading.Event()

    def set_phase(self, phase: str) -> None:
        """Tag canary requests from now on with the measurement phase."""
        with self._lock:
            self._phase = phase

    def stop(self) -> None:
        """Ask the canary probe to stop and wait for it to exit."""
        self._stop_event.set()
        self.join(timeout=10)

    def records(self) -> list[dict]:
        """Return a snapshot copy of every recorded canary attempt."""
        with self._lock:
            return list(self._records)

    def summary(self, phase: str) -> dict:
        """Return attempts, blocked count and any leak status for one phase."""
        selected = [record for record in self.records() if record["phase"] == phase]
        statuses = collections.Counter(str(record["status"]) for record in selected)
        return {
            "attempts": len(selected),
            "blocked": sum(1 for record in selected if record["status"] == 403),
            "statuses": dict(sorted(statuses.items())),
            "leaked": sum(1 for record in selected if record["status"] == 200),
            "errors": sum(1 for record in selected if record.get("error")),
        }

    def run(self) -> None:
        """Send the CRS canary path until stopped."""
        conn: http.client.HTTPConnection | None = None
        try:
            while not self._stop_event.is_set():
                with self._lock:
                    phase = self._phase
                started = time.perf_counter()
                status = 0
                error = ""
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
                    conn.request("GET", rx.CANARY_PATH, headers={
                        "Host": self.host, "User-Agent": "Aegis-traffic-canary/1.0",
                        "Accept": "*/*", "Connection": "keep-alive",
                        "X-Forwarded-For": CANARY_IDENTITY,
                        "X-Exhaustion-Canary": rx.CANARY_MARKER,
                        "X-Benchmark-Id": "canary",
                    })
                    response = conn.getresponse()
                    response.read()
                    status = response.status
                    if response.will_close:
                        conn.close()
                        conn = None
                except (OSError, http.client.HTTPException) as failure:
                    error = type(failure).__name__
                    if conn is not None:
                        conn.close()
                        conn = None
                elapsed = (time.perf_counter() - started) * 1000
                with self._lock:
                    self._records.append({
                        "phase": phase, "start": started, "end": time.perf_counter(),
                        "latency_ms": round(elapsed, 3), "status": status, "error": error,
                    })
                self._stop_event.wait(self.interval)
        finally:
            if conn is not None:
                conn.close()


class MetricSampler(threading.Thread):
    """Samples the replica's metrics until stopped, keeping every sample."""

    def __init__(self, api: BenchmarkAPI, service: str = "app", interval: float = 0.25) -> None:
        super().__init__(daemon=True)
        self.api = api
        self.service = service
        self.interval = interval
        self.samples: list[tuple[float, dict[str, float]]] = []
        self.error = ""
        self._stop = threading.Event()
        self._done = threading.Event()

    def run(self) -> None:
        """Sample every interval until stop is set."""
        try:
            while not self._stop.wait(self.interval):
                try:
                    self.samples.append((time.monotonic(), self.api.metrics(self.service)))
                except (OSError, urllib.error.URLError, http.client.HTTPException, AssertionError) as error:
                    self.error = str(error)[:160]
                    break
        finally:
            self._done.set()

    def stop(self) -> None:
        """Stop sampling and wait for the thread to exit."""
        self._stop.set()
        self._done.wait(timeout=10)

    def peaks(self, start: float, end: float) -> dict[str, float]:
        """Return peak values of the named gauges between two timestamps."""
        selected = [metrics for at, metrics in self.samples if start <= at <= end]
        names = {
            "peak_rss_mb": "process_resident_memory_bytes",
            "peak_goroutines": "go_goroutines",
            "peak_fds": "process_open_fds",
            "peak_reservations": RESERVATION_METRIC,
            "peak_open_connections": "aegis_open_connections",
        }
        out: dict[str, float] = {}
        for key, metric in names.items():
            peak = max((float(sample.get(metric, 0.0)) for sample in selected), default=0.0)
            out[key] = round(peak / 1048576, 1) if key == "peak_rss_mb" else int(peak)
        return out


def check_replica(stack: BenchmarkStack, service: str = "app") -> dict:
    """Return replica state and whether it crashed, restarted or was OOM-killed."""
    info = stack.inspect(service)
    crashed = (not info["running"]) or info["restarts"] > 0 or info["oom_killed"]
    info["crashed"] = bool(crashed)
    return info
