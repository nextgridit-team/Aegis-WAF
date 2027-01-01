#!/usr/bin/env python3
"""Traffic benchmarks for inspection-heavy and hostile traffic (issue #1253).

Runs two benchmarks against one isolated Compose project (PostgreSQL, a
fixture upstream and one Aegis replica on random localhost ports):

- inspection: legitimate bodies close to the 1 MiB inspection limit across
  bundled, custom, community and API-contract configurations with response
  inspection on; records per-core requests/s, p50, p99 and allocated bytes per
  request.
- hostile: the four normal visitor shapes (#1240) stream continuously while
  many-connection, malformed, slow-header, slow-body, expensive-rule and mixed
  attacks run; records visitor outcomes before/during/after, recovery time,
  Aegis CPU/memory/inspection reservations and attacker cost per request and
  per KB sent.

Modes:
  --short   small request counts and short attack windows for CI
  default   long counts and timeout windows for releases
  --short-windows standard|comparison  standard keeps the nightly measurement basis;
            comparison shortens the short-mode windows so a three-pair comparison
            fits five minutes (compare-traffic.py passes comparison)

Only the Compose project's loopback ports, its own network and documentation
hostnames/IP ranges are used. Removes only what it starts. A weakness found is
a security finding and must be reported privately through the repository's
finding process, never in a public issue or PR.

Exit status: 0 when every workload met the fixed marks and the committed pass
marks; 1 on a hard failure (crash, OOM, reinstated restart, Block-mode request
without inspection, an attack phase that recorded traffic errors or no attacker
requests, a stopped metric sampler, a failed legitimate request, or a missed
pass mark).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.client
import json
import os
import platform
import secrets
import sys
import threading
import time
from pathlib import Path

import image_capabilities
import inspection_workloads
import resource_exhaustion_lib as rx
import traffic_benchmark_attacks as attacks
import traffic_benchmark_lib as lib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = "aegis-waf:traffic-benchmark"
DEFAULT_BASELINE = ROOT / "tests" / "traffic_benchmark_baseline.json"
INSPECTION_TIMEOUT = 30.0
SHORT_INSPECTION_WORKLOAD = "json_fields"
SHORT_INSPECTION_REQUESTS = 1
LONG_REQUESTS = 4
SHORT_BASELINE_S = 1.5
LONG_BASELINE_S = 10.0
SHORT_SETTLE_S = 0.2
LONG_SETTLE_S = 4.0
SHORT_RECOVERY_TIMEOUT_S = 5.0
LONG_RECOVERY_TIMEOUT_S = 30.0
SHORT_ATTACK_S = 1.0
LONG_ATTACK_S = 12.0
SHORT_PRE_S = 0.2
LONG_PRE_S = 5.0
COMPARISON_SHORT_BASELINE_S = 0.5
COMPARISON_SHORT_SETTLE_S = 0.03
COMPARISON_SHORT_ATTACK_S = 0.3
COMPARISON_SHORT_PRE_S = 0.03
FIXED_NORMAL_CORRECT_RATIO_MIN = 0.98


@dataclass(frozen=True)
class ShortWindows:
    """Short-mode timing windows for the standard run or a paced comparison."""

    baseline_s: float
    settle_s: float
    attack_s: float
    pre_s: float


SHORT_WINDOWS = {
    "standard": ShortWindows(SHORT_BASELINE_S, SHORT_SETTLE_S,
                             SHORT_ATTACK_S, SHORT_PRE_S),
    "comparison": ShortWindows(COMPARISON_SHORT_BASELINE_S, COMPARISON_SHORT_SETTLE_S,
                               COMPARISON_SHORT_ATTACK_S, COMPARISON_SHORT_PRE_S),
}


def short_windows(profile: str) -> ShortWindows:
    """Return the short-mode timing windows for the selected profile."""
    if profile not in SHORT_WINDOWS:
        raise ValueError(f"unknown short window profile {profile!r}; choose from "
                         + ", ".join(SHORT_WINDOWS))
    return SHORT_WINDOWS[profile]


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Any usage error prints the full help, not terse usage."""

    def error(self, message: str) -> None:
        """Print the error and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Inspection-heavy and hostile-traffic benchmarks for Aegis.",
        epilog=("Examples:\n"
                "  python3 tests/traffic-benchmark.py --short --out /tmp/traffic-benchmark\n"
                "  python3 tests/traffic-benchmark.py --out /tmp/traffic-benchmark-long\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--short", action="store_true",
                        help="small counts and short attack windows, suitable for CI")
    parser.add_argument("--short-windows", choices=tuple(SHORT_WINDOWS), default="standard",
                        help="short-mode timing windows: standard keeps the nightly measurement "
                             "basis; comparison shortens them so a three-pair comparison fits five "
                             "minutes (requires --short; default: standard)")
    parser.add_argument("--image", default=DEFAULT_IMAGE,
                        help="Aegis image tag to build or reuse")
    parser.add_argument("--no-build", action="store_true",
                        help="skip docker build and use the existing --image")
    parser.add_argument("--out", default=".",
                        help="directory for traffic-benchmark-report.json and .md")
    parser.add_argument("--benchmark", choices=("inspection", "hostile", "both"), default="both",
                        help="benchmark to run (default: both)")
    parser.add_argument("--baseline", default="",
                        help="pass-mark baseline JSON (default: tests/traffic_benchmark_baseline.json)")
    parser.add_argument("--capabilities", default="",
                        help="capability JSON shared with another build (probed from this image when omitted)")
    parser.add_argument("--short-workload", action="append", default=None, metavar="NAME",
                        help="inspection workload for --short, repeatable or comma-separated "
                             "(names: " + ", ".join(inspection_workloads.WORKLOAD_NAMES)
                             + "; default: " + SHORT_INSPECTION_WORKLOAD + ")")
    return parser


def _resolve_short_workloads(values) -> list[str]:
    """Return the selected short-mode inspection workloads in report order."""
    names: list[str] = []
    for value in values or []:
        for part in str(value).split(","):
            name = part.strip()
            if not name:
                continue
            if name not in inspection_workloads.WORKLOAD_NAMES:
                raise ValueError(f"unknown short workload {name!r}; choose from "
                                 + ", ".join(inspection_workloads.WORKLOAD_NAMES))
            if name not in names:
                names.append(name)
    if not names:
        names = [SHORT_INSPECTION_WORKLOAD]
    order = {name: index for index, name in enumerate(inspection_workloads.WORKLOAD_NAMES)}
    return sorted(names, key=lambda name: order[name])


def _baseline_path(args, parser: FullHelpArgumentParser) -> Path | None:
    """Return the baseline file to grade against, or None for reporting only."""
    if args.baseline:
        path = Path(args.baseline).resolve()
        if not path.is_file():
            parser.error(f"--baseline file does not exist: {path}")
        return path
    return DEFAULT_BASELINE if DEFAULT_BASELINE.is_file() else None


def _load_marks(path: Path | None) -> dict:
    """Read the pass-mark baseline JSON, returning an empty mapping when absent."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"could not read baseline {path}: {error}") from error
    if not isinstance(data, dict):
        raise RuntimeError(f"baseline {path} is not a JSON object")
    return data


def _image_info(image: str) -> tuple[str, str]:
    """Return the built image id and source revision label."""
    data = json.loads(rx.run_command(["docker", "image", "inspect", image], timeout=60))[0]
    revision = data.get("Config", {}).get("Labels", {}).get(
        "org.opencontainers.image.revision", "local working tree")
    return str(data.get("Id", "")), str(revision)


def _host_info() -> dict:
    """Describe the host that ran the benchmark."""
    cpu = next((line.split(":", 1)[1].strip()
                for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines()
                if line.startswith("model name")), platform.machine())
    return {"cpu_model": cpu, "available_cpus": len(os.sched_getaffinity(0)),
            "platform": platform.platform()}


def _setup_admin(stack: lib.BenchmarkStack, api: lib.BenchmarkAPI) -> None:
    """Create the first administrator, sign in and verify the session."""
    password = secrets.token_urlsafe(32)
    api.request("POST", "/api/setup", {
        "username": "traffic-admin", "password": password,
        "secret": (stack.secret_dir / "bootstrap_secret").read_text(encoding="utf-8").strip()},
        expected=201)
    api.login("traffic-admin", password)
    api.request("GET", "/api/me")


def _create_rules(api: lib.BenchmarkAPI, site_id: int, prefix: str,
                  count: int) -> list[int]:
    """Create non-matching custom rules for one policy variant."""
    ids: list[int] = []
    for index in range(count):
        spec = {
            "schema_version": 1, "name": f"Benchmark {prefix} {index:03d}",
            "scope": {"site_id": site_id},
            "all": [{"field": "path", "op": "equals",
                     "value": f"/benchmark-never-{prefix}-{index:03d}"}],
            "action": "block", "ttl_seconds": 3600,
        }
        response = api.request("POST", "/api/rules", spec)
        ids.append(int(response["id"]))
    return ids


def _baseline_view(api: lib.BenchmarkAPI) -> dict:
    """Return the bundled Block baseline policy view."""
    for policy in api.request("GET", "/api/policies"):
        spec = policy.get("spec") or {}
        if policy.get("built_in") and spec.get("name") == "Baseline protection":
            return policy
    raise RuntimeError("the bundled Block baseline policy was not found")


def _wait_inspection_ready(app, hosts: list[str]) -> None:
    """Wait until every variant host blocks a canary and response inspection."""
    for host in hosts:
        rx.eventually(lambda h=host: _probe_status(app, h, rx.CANARY_PATH,
                                                   {"Accept": "*/*"}, 403), seconds=120)
        rx.eventually(lambda h=host: _probe_status(app, h, "/benchmark-response-canary",
                                                   {"Accept": "text/html"}, 502), seconds=120)


def _probe_status(app, host: str, path: str, headers: dict, expected: int) -> bool:
    """Raise unless the path answers expected; return True when it does."""
    client = rx.HTTPClient(app.http_port, host)
    status, _ = client.get(path, headers)
    if status != expected:
        raise AssertionError(f"GET {path} on {host} answered {status}, expected {expected}")
    return True


def _setup_inspection_sites(api: lib.BenchmarkAPI, cert_id: int, subnet: str,
                            baseline: dict, plan: dict) -> tuple[dict, dict]:
    """Create the inspection variants, their rules, policies and contract."""
    variants = list(plan["variants"])
    sites: dict[str, int] = {}
    for variant in variants:
        sites[variant] = lib.create_site(
            api, f"Traffic benchmark {variant}", [lib.VARIANT_HOSTS[variant]], cert_id)
        lib.configure_protection(api, sites[variant], [subnet, "127.0.0.0/8"])
    custom_ids = {
        "custom": _create_rules(api, sites["custom"], "custom", plan["custom_counts"]["custom"])
        if "custom" in variants else [],
        "all": _create_rules(api, sites["all"], "all", plan["custom_counts"]["all"])
        if "all" in variants else [],
    }
    policies: dict[str, int] = {}
    for variant in variants:
        ids = custom_ids.get(variant, [])
        spec = lib.apply_policy_variant(baseline["spec"], variant, ids,
                                        community_selection=plan["community_selection"])
        assignment = [{"site_id": sites[variant], "source_cidrs": [], "priority": 10000}]
        if variant == "bundled":
            response = api.request("PUT", f"/api/policies/{baseline['id']}", {
                "spec": spec, "revision": baseline["revision"], "applications": assignment})
        else:
            response = api.request("POST", "/api/policies", {
                "spec": spec, "revision": 0, "applications": assignment})
        policies[variant] = int(response["id"])
    document = inspection_workloads.contract_document()
    for variant in ("contract", "all"):
        if variant in variants:
            api.request("POST", f"/api/sites/{sites[variant]}/api-contract",
                        {"document": document}, expected=201)
    return sites, policies


def _setup_hostile_site(api: lib.BenchmarkAPI, cert_id: int, subnet: str,
                        baseline: dict, community_selection: str = lib.DEFAULT_COMMUNITY_SELECTION) -> int:
    """Create the hostile-traffic site with the Bundled Block baseline policy."""
    site_id = lib.create_site(
        api, "Traffic benchmark hostile", [lib.HOSTILE_HOST, rx.SITE_HOST], cert_id)
    lib.configure_protection(api, site_id, [subnet, "127.0.0.0/8"])
    spec = lib.hostile_policy_spec(baseline["spec"], community_selection=community_selection)
    response = api.request("POST", "/api/policies", {
        "spec": spec, "revision": 0,
        "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000}]})
    if int(response["id"]) < 1:
        raise RuntimeError("hostile benchmark policy was not created")
    return site_id


def _measure_inspection(api: lib.BenchmarkAPI, app, host: str,
                        workload: inspection_workloads.HeavyRequest, requests: int) -> dict:
    """Measure one heavy workload on one variant through a keep-alive socket."""
    conn = http.client.HTTPConnection("127.0.0.1", app.http_port, timeout=INSPECTION_TIMEOUT)
    headers = {"Host": host, "User-Agent": "Aegis-traffic-benchmark/1.0",
               "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
               "Content-Type": workload.content_type, "Connection": "keep-alive"}
    latencies: list[float] = []
    try:
        if requests > 1:
            conn.request("POST", workload.target, body=workload.body, headers=headers)
            response = conn.getresponse()
            _ = response.read()
            if response.status != 200:
                raise AssertionError(f"warm-up {workload.name} on {host} answered {response.status}")
        before = api.metrics("app")
        started = time.perf_counter()
        for _ in range(requests):
            request_started = time.perf_counter()
            conn.request("POST", workload.target, body=workload.body, headers=headers)
            response = conn.getresponse()
            body = response.read()
            elapsed = (time.perf_counter() - request_started) * 1000
            status = response.status
            if response.will_close:
                conn.close()
                conn = http.client.HTTPConnection("127.0.0.1", app.http_port, timeout=INSPECTION_TIMEOUT)
            if status != 200 or not _heavy_response_ok(body):
                raise AssertionError(f"{workload.name} on {host} answered {status} with {len(body)} bytes")
            latencies.append(elapsed)
        wall = max(time.perf_counter() - started, 1e-9)
        after = api.metrics("app")
    finally:
        conn.close()
    cpu_seconds = max(0.0, float(after.get("process_cpu_seconds_total", 0.0))
                      - float(before.get("process_cpu_seconds_total", 0.0)))
    allocated = max(0.0, float(after.get(lib.ALLOC_TOTAL_METRIC, 0.0))
                    - float(before.get(lib.ALLOC_TOTAL_METRIC, 0.0)))
    if lib.ALLOC_TOTAL_METRIC not in before or lib.ALLOC_TOTAL_METRIC not in after:
        raise AssertionError("the replica metrics did not expose go_memstats_alloc_bytes_total")
    return {
        "workload": workload.name, "variant": "", "host": host,
        "body_bytes": len(workload.body), "requests": requests,
        "response_inspection": "block",
        "single_connection_requests_per_second": round(requests / wall, 1),
        "per_core_requests_per_second": round(requests / cpu_seconds, 1) if cpu_seconds > 0 else 0.0,
        "cpu_seconds": round(cpu_seconds, 3),
        "cpu_cores_used": round(cpu_seconds / wall, 3),
        "allocated_bytes_per_request": round(allocated / requests, 1),
        "p50_ms": lib.percentile(latencies, 0.50),
        "p99_ms": lib.percentile(latencies, 0.99),
        "mean_ms": round(sum(latencies) / len(latencies), 3),
        "all_succeeded": True,
    }


def _heavy_response_ok(body: bytes) -> bool:
    """Return whether a heavy benchmark response arrived complete and intact."""
    return (len(body) > 100000 and body.startswith(b"<!doctype html><html>")
            and b"benchmark response start" in body and body.rstrip().endswith(b"</html>"))


def _inspection_workloads(args) -> tuple:
    """Return the inspection-heavy workloads selected for this run."""
    workloads = inspection_workloads.heavy_requests()
    if not args.short:
        return workloads
    selected = _resolve_short_workloads(getattr(args, "short_workload", None))
    return tuple(item for item in workloads if item.name in selected)


def run_inspection_benchmark(stack: lib.BenchmarkStack, api: lib.BenchmarkAPI,
                             sites: dict, args, plan: dict | None = None) -> dict:
    """Run benchmark 2: inspection-heavy legitimate requests across variants."""
    app = rx.AppTarget(stack, "app", lib.HOSTILE_HOST)
    variants = list(plan["variants"]) if plan else list(lib.INSPECTION_VARIANTS)
    hosts = [lib.VARIANT_HOSTS[variant] for variant in variants]
    _wait_inspection_ready(app, hosts)
    requests = SHORT_INSPECTION_REQUESTS if args.short else LONG_REQUESTS
    rows = []
    workloads = _inspection_workloads(args)
    for variant in variants:
        host = lib.VARIANT_HOSTS[variant]
        for workload in workloads:
            row = _measure_inspection(api, app, host, workload, requests)
            row["variant"] = variant
            rows.append(row)
            print(f"INSPECTION {variant}/{workload.name}: "
                  f"{row['per_core_requests_per_second']} req/s/core, p50 {row['p50_ms']} ms, "
                  f"p99 {row['p99_ms']} ms, {row['allocated_bytes_per_request']} B/req", flush=True)
    return {"mode": "short" if args.short else "long", "configurations": variants,
            "workloads": [workload.name for workload in workloads], "requests_per_cell": requests,
            "rows": rows}


@dataclass
class PhaseContext:
    """Shared state for one running attack phase."""

    stack: lib.BenchmarkStack
    app: object
    api: lib.BenchmarkAPI
    site_id: int
    short: bool
    attack_seconds: float
    reused: dict
    stop: threading.Event
    results: dict
    errors: list


def _capture(ctx: PhaseContext, label: str, function) -> None:
    """Run one attack component and keep its observation or error."""
    try:
        result = function()
    except Exception as failure:  # recorded in the phase row
        ctx.errors.append(f"{label}: {type(failure).__name__}: {failure}")
        result = {"requests": 0, "bytes_sent": 0, "errors": 1,
                  "statuses": {}, "failure": str(failure)}
    if label not in ctx.results:
        ctx.results[label] = result


def _start_capture(ctx: PhaseContext, label: str, function) -> threading.Thread:
    """Start one attack component in a background thread."""
    thread = threading.Thread(target=_capture, args=(ctx, label, function), daemon=True)
    thread.start()
    return thread


def _join_capture(ctx: PhaseContext, label: str, thread: threading.Thread,
                  timeout: float) -> None:
    """Join one attack component and record it when it did not finish in time."""
    thread.join(timeout=timeout)
    if label in ctx.results:
        return
    detail = (f"still running after {timeout:g} s" if thread.is_alive()
              else "finished without recording an observation")
    ctx.errors.append(f"{label}: {detail}")
    ctx.results[label] = {"requests": 0, "bytes_sent": 0, "errors": 1,
                          "statuses": {}, "failure": detail}


def _run_reuse_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> None:
    """Run one reused #400 case attack to completion."""
    case = ctx.reused[spec.reuse[0]]
    thread = _start_capture(ctx, "case", lambda: attacks.run_case_once(case))
    _join_capture(ctx, "case", thread, 180)


def _run_timed_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> None:
    """Run the malformed stream for the timed phase window."""
    seconds = ctx.attack_seconds
    timed = _timed_stop(ctx.stop, seconds)
    thread = _start_capture(ctx, "malformed", lambda: attacks.run_malformed(
        ctx.app.http_port, rx.SITE_HOST, timed, ctx.short))
    _join_capture(ctx, "malformed", thread, seconds + 30)
    ctx.stop.set()


def _run_expensive_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> None:
    """Run the #400 expensive-rule cases repeatedly for the window."""
    seconds = ctx.attack_seconds
    cases = [ctx.reused[case_id] for case_id in spec.reuse]
    thread = _start_capture(ctx, "expensive", lambda: attacks.run_cases_repeatedly(
        cases, ctx.stop, seconds))
    _join_capture(ctx, "expensive", thread, seconds + 30)


def _run_many_connections_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> None:
    """Run #400 idle keep-alive connections with new-connection churn."""
    idle_case = ctx.reused[spec.reuse[0]]
    idle_thread = _start_capture(ctx, "idle", lambda: attacks.run_case_once(idle_case))
    churn_thread = _start_capture(ctx, "churn", lambda: attacks.run_connection_churn(
        ctx.app.http_port, rx.SITE_HOST, ctx.stop, ctx.short))
    _join_capture(ctx, "idle", idle_thread, 180)
    ctx.stop.set()
    _join_capture(ctx, "churn", churn_thread, 30)


def _run_mixed_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> None:
    """Run all categories together until the short slow cases complete."""
    mixed = attacks.reused_cases(ctx.stack, ctx.app, ctx.api, ctx.site_id, True)
    slow = [
        ("slow_headers", _start_capture(ctx, "slow_headers",
                                        lambda: attacks.run_case_once(mixed["conn.slow_headers"]))),
        ("slow_body", _start_capture(ctx, "slow_body",
                                     lambda: attacks.run_case_once(mixed["conn.slow_body"]))),
    ]
    loops = [
        ("malformed", _start_capture(ctx, "malformed", lambda: attacks.run_malformed(
            ctx.app.http_port, rx.SITE_HOST, ctx.stop, ctx.short))),
        ("churn", _start_capture(ctx, "churn", lambda: attacks.run_connection_churn(
            ctx.app.http_port, rx.SITE_HOST, ctx.stop, ctx.short))),
        ("expensive", _start_capture(ctx, "expensive", lambda: attacks.run_cases_repeatedly(
            [ctx.reused["detection.regex_backtracking"], ctx.reused["detection.decode_chain"]],
            ctx.stop, None))),
    ]
    for label, thread in slow:
        _join_capture(ctx, label, thread, 180)
    ctx.stop.set()
    for label, thread in loops:
        _join_capture(ctx, label, thread, 30)


PHASE_RUNNERS = {
    "reuse": _run_reuse_phase,
    "timed": _run_timed_phase,
    "expensive": _run_expensive_phase,
    "many_connections": _run_many_connections_phase,
    "mixed": _run_mixed_phase,
}


def _short_malformed(ctx: PhaseContext) -> None:
    """Run the malformed stream briefly for short mode."""
    _capture(ctx, "malformed", lambda: attacks.run_malformed(
        ctx.app.http_port, rx.SITE_HOST,
        _timed_stop(threading.Event(), ctx.attack_seconds), True))


def _short_slow_headers(ctx: PhaseContext) -> None:
    """Run the abbreviated slow-header stream for short mode."""
    _capture(ctx, "slow_headers", lambda: attacks.run_short_slow_headers(
        ctx.app.http_port, rx.SITE_HOST, ctx.attack_seconds))


def _short_slow_body(ctx: PhaseContext) -> None:
    """Run the abbreviated slow-body stream for short mode."""
    _capture(ctx, "slow_body", lambda: attacks.run_short_slow_body(
        ctx.app.http_port, rx.SITE_HOST, ctx.attack_seconds))


def _short_expensive(ctx: PhaseContext) -> None:
    """Run the expensive-rule cases briefly for short mode."""
    cases = [ctx.reused[case_id] for case_id in
             ("detection.regex_backtracking", "detection.decode_chain")]
    _capture(ctx, "expensive", lambda: attacks.run_cases_repeatedly(
        cases, _timed_stop(threading.Event(), ctx.attack_seconds), None))


def _short_many_connections(ctx: PhaseContext) -> None:
    """Run idle keep-alive sockets and connection churn briefly for short mode."""
    idle = _start_capture(ctx, "idle", lambda: attacks.run_short_idle_connections(
        ctx.app.http_port, rx.SITE_HOST, ctx.attack_seconds))
    stop = threading.Event()
    churn = _start_capture(ctx, "churn", lambda: attacks.run_connection_churn(
        ctx.app.http_port, rx.SITE_HOST, _timed_stop(stop, ctx.attack_seconds), True))
    _join_capture(ctx, "idle", idle, ctx.attack_seconds + 10)
    stop.set()
    _join_capture(ctx, "churn", churn, 10)


def _short_mixed(ctx: PhaseContext) -> None:
    """Run all abbreviated attack streams together for short mode."""
    stop = threading.Event()
    slow = [
        ("slow_headers", _start_capture(ctx, "slow_headers", lambda: attacks.run_short_slow_headers(
            ctx.app.http_port, rx.SITE_HOST, ctx.attack_seconds))),
        ("slow_body", _start_capture(ctx, "slow_body", lambda: attacks.run_short_slow_body(
            ctx.app.http_port, rx.SITE_HOST, ctx.attack_seconds))),
    ]
    loops = [
        ("malformed", _start_capture(ctx, "malformed", lambda: attacks.run_malformed(
            ctx.app.http_port, rx.SITE_HOST, _timed_stop(stop, ctx.attack_seconds), True))),
        ("churn", _start_capture(ctx, "churn", lambda: attacks.run_connection_churn(
            ctx.app.http_port, rx.SITE_HOST, _timed_stop(stop, ctx.attack_seconds), True))),
        ("expensive", _start_capture(ctx, "expensive", lambda: attacks.run_cases_repeatedly(
            [ctx.reused["detection.regex_backtracking"],
             ctx.reused["detection.decode_chain"]], stop, None))),
    ]
    for label, thread in slow:
        _join_capture(ctx, label, thread, ctx.attack_seconds + 10)
    stop.set()
    for label, thread in loops:
        _join_capture(ctx, label, thread, 10)


SHORT_PHASE_RUNNERS = {
    "many_connections": _short_many_connections,
    "malformed_requests": _short_malformed,
    "slow_headers": _short_slow_headers,
    "slow_body": _short_slow_body,
    "expensive_rules": _short_expensive,
    "mixed": _short_mixed,
}


def _run_attack_phase(ctx: PhaseContext, spec: attacks.PhaseSpec) -> dict:
    """Start one attack phase and return its aggregated observation."""
    if ctx.short:
        short_runner = SHORT_PHASE_RUNNERS.get(spec.phase_id)
        if short_runner is None:
            raise RuntimeError(f"no short runner for attack phase {spec.phase_id!r}")
        short_runner(ctx)
        return _aggregate_attacks(ctx.results, ctx.errors)
    runner = PHASE_RUNNERS.get(spec.kind)
    if runner is None:
        raise RuntimeError(f"unknown attack phase kind {spec.kind!r}")
    runner(ctx, spec)
    return _aggregate_attacks(ctx.results, ctx.errors)


def _timed_stop(stop: threading.Event, seconds: float) -> threading.Event:
    """Return a stop event that fires after seconds while still honoring stop."""
    combined = threading.Event()
    deadline = time.monotonic() + seconds

    def forward() -> None:
        while not combined.is_set() and time.monotonic() < deadline:
            if stop.wait(0.05):
                combined.set()
                return
        combined.set()

    threading.Thread(target=forward, daemon=True).start()
    return combined


def _observed_statuses(observed: dict) -> dict:
    """Return the status counts carried by one attack observation."""
    statuses = observed.get("statuses")
    if statuses:
        return statuses
    return (observed.get("observation") or {}).get("statuses") or {}


def _merge_observed(total: dict, observed: dict) -> None:
    """Add one component observation into aggregate attacker totals."""
    total["requests"] += int(observed.get("requests") or 0)
    total["bytes_sent"] += int(observed.get("bytes_sent") or 0)
    total["errors"] += int(observed.get("errors") or 0)
    for status, count in _observed_statuses(observed).items():
        total["statuses"][str(status)] = total["statuses"].get(str(status), 0) + int(count)
    rounds = int(observed.get("rounds") or 0)
    if rounds:
        total["rounds"] = int(total.get("rounds", 0)) + rounds


def _aggregate_attacks(results: dict[str, dict], errors: list[str]) -> dict:
    """Combine component observations into one attacker-cost summary."""
    total = {"requests": 0, "bytes_sent": 0, "errors": 0, "statuses": {},
             "components": list(results), "attack_errors": list(errors)}
    for observed in results.values():
        _merge_observed(total, observed)
    return total


def _recovery_for_phase(stream: lib.NormalVisitorStream, after_phase: str, stop_time: float,
                        ceiling_ms: float, timeout_s: float) -> dict:
    """Poll the visitor stream until normal service returns or the bound expires."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        summary = lib.recovery_summary(stream.records(), after_phase, stop_time, ceiling_ms)
        if summary["recovered"]:
            return summary
        time.sleep(0.1)
    return lib.recovery_summary(stream.records(), after_phase, stop_time, ceiling_ms)


def _phase_resources(sampler: lib.MetricSampler, before: dict, after: dict,
                     start: float, end: float) -> dict:
    """Build the Aegis resource summary for one attack window."""
    peaks = sampler.peaks(start, end)
    for key, metric in (("peak_rss_mb", "process_resident_memory_bytes"),
                        ("peak_goroutines", "go_goroutines"), ("peak_fds", "process_open_fds"),
                        ("peak_reservations", lib.RESERVATION_METRIC)):
        base = max(float(before.get(metric, 0.0)), float(after.get(metric, 0.0)))
        if key == "peak_rss_mb":
            peaks[key] = max(float(peaks.get(key, 0.0)), round(base / 1048576, 1))
        else:
            peaks[key] = max(int(peaks.get(key, 0)), int(base))
    cpu = max(0.0, float(after.get("process_cpu_seconds_total", 0.0))
              - float(before.get("process_cpu_seconds_total", 0.0)))
    duration = max(end - start, 1e-9)
    peaks["cpu_seconds"] = round(cpu, 3)
    peaks["cpu_cores"] = round(cpu / duration, 3)
    return peaks


@dataclass
class HostileRun:
    """Shared state for the hostile-traffic phases."""

    stack: lib.BenchmarkStack
    app: object
    api: lib.BenchmarkAPI
    site_id: int
    short: bool
    reused: dict
    stream: lib.NormalVisitorStream
    canary: lib.CanaryStream
    sampler: lib.MetricSampler
    baseline: dict
    ceiling: float
    pre_seconds: float
    settle_seconds: float
    recovery_timeout: float
    attack_seconds: float


@dataclass
class HostileMeasurement:
    """Measurements collected for one completed hostile phase."""

    before_phase: str
    during_phase: str
    observed: dict
    resources: dict
    recovery: dict
    replica_state: dict
    canary_during: dict
    canary_after: dict
    canary_leak_delta: int
    duration_s: float
    after_visitors: dict
    before_visitors: dict


def _run_hostile_phase(run: HostileRun, spec: attacks.PhaseSpec) -> dict:
    """Measure normal visitors, resources and cost for one attack phase."""
    before_phase = f"before:{spec.phase_id}"
    during_phase = f"during:{spec.phase_id}"
    after_phase = f"after:{spec.phase_id}"
    run.stream.set_phase(before_phase)
    run.canary.set_phase(before_phase)
    time.sleep(run.pre_seconds)
    before_visitors = run.stream.summary(before_phase)
    run.stream.set_phase(during_phase)
    run.canary.set_phase(during_phase)
    before_metrics = run.api.metrics("app")
    canary_before = run.stack.canary_count()
    attack_start = time.monotonic()
    ctx = PhaseContext(run.stack, run.app, run.api, run.site_id, run.short,
                       run.attack_seconds, run.reused, threading.Event(), {}, [])
    observed = _run_attack_phase(ctx, spec)
    attack_end = time.monotonic()
    after_metrics = run.api.metrics("app")
    replica_state = lib.check_replica(run.stack)
    canary_after = run.stack.canary_count()
    run.stream.set_phase(after_phase)
    run.canary.set_phase(after_phase)
    recovery = _recovery_for_phase(run.stream, after_phase, attack_end, run.ceiling,
                                   run.recovery_timeout)
    time.sleep(run.settle_seconds)
    measured = HostileMeasurement(
        before_phase, during_phase, observed,
        _phase_resources(run.sampler, before_metrics, after_metrics, attack_start, attack_end),
        recovery, replica_state, run.canary.summary(during_phase),
        run.canary.summary(after_phase), canary_after - canary_before,
        attack_end - attack_start, run.stream.summary(after_phase), before_visitors)
    row = _hostile_row(run, spec, measured)
    print(f"HOSTILE {spec.phase_id}: visitors during "
          f"{row['visitors']['during']['correct_ratio']} correct, "
          f"p99 {row['visitors']['during']['p99_ms']} ms, "
          f"recovery {recovery.get('seconds')} s, "
          f"peak reservations {measured.resources['peak_reservations']}", flush=True)
    run.stream.set_phase("idle")
    run.canary.set_phase("idle")
    return row


def run_hostile_benchmark(stack: lib.BenchmarkStack, api: lib.BenchmarkAPI,
                          site_id: int, args) -> dict:
    """Run benchmark 3: normal visitors beside hostile traffic."""
    short = bool(args.short)
    windows = short_windows(getattr(args, "short_windows", "standard"))
    app = rx.AppTarget(stack, "app", lib.HOSTILE_HOST)
    rx.eventually(lambda: _probe_status(app, lib.HOSTILE_HOST, rx.CANARY_PATH,
                                        {"Accept": "*/*"}, 403), seconds=120)
    rx.eventually(lambda: _probe_status(app, rx.SITE_HOST, rx.CANARY_PATH,
                                        {"Accept": "*/*"}, 403), seconds=120)
    stream = lib.NormalVisitorStream(app.http_port, lib.HOSTILE_HOST)
    canary = lib.CanaryStream(app.http_port, rx.SITE_HOST)
    sampler = lib.MetricSampler(api, "app")
    stream.start()
    canary.start()
    sampler.start()
    phases: list[dict] = []
    try:
        stream.set_phase("warmup")
        canary.set_phase("warmup")
        time.sleep(0.3 if short else 1.5)
        stream.set_phase("before")
        canary.set_phase("before")
        time.sleep(windows.baseline_s if short else LONG_BASELINE_S)
        baseline = stream.summary("before")
        run = HostileRun(
            stack, app, api, site_id, short,
            attacks.reused_cases(stack, app, api, site_id, short),
            stream, canary, sampler, baseline, lib.normal_ceiling_ms(baseline),
            windows.pre_s if short else LONG_PRE_S,
            windows.settle_s if short else LONG_SETTLE_S,
            SHORT_RECOVERY_TIMEOUT_S if short else LONG_RECOVERY_TIMEOUT_S,
            windows.attack_s if short else LONG_ATTACK_S)
        for spec in attacks.PHASE_SPECS:
            phases.append(_run_hostile_phase(run, spec))
    finally:
        stream.stop()
        canary.stop()
        sampler.stop()
    return {"mode": "short" if short else "long", "baseline": baseline,
            "normal_ceiling_ms": run.ceiling, "phases": phases,
            "metric_sampler_error": sampler.error,
            "final_replica": lib.check_replica(stack)}


def _hostile_row(run: HostileRun, spec: attacks.PhaseSpec,
                 measured: HostileMeasurement) -> dict:
    """Assemble one hostile-traffic phase row."""
    observed = measured.observed
    resources = measured.resources
    requests = int(observed.get("requests") or 0)
    bytes_sent = int(observed.get("bytes_sent") or 0)
    cpu_seconds = float(resources.get("cpu_seconds", 0.0))
    cpu_ms_per_request = cpu_seconds * 1000 / requests if requests else 0.0
    cpu_ms_per_kb = cpu_seconds * 1000 / (bytes_sent / 1024) if bytes_sent else 0.0
    passed_without = bool(measured.canary_leak_delta > 0
                          or measured.canary_during.get("leaked")
                          or measured.canary_after.get("leaked"))
    return {
        "id": spec.phase_id, "title": spec.title, "kind": spec.kind,
        "during_phase": measured.during_phase,
        "duration_s": round(measured.duration_s, 2),
        "attack": observed,
        "attacker_cost": {
            "attack_requests": requests, "attack_bytes_sent": bytes_sent,
            "aegis_cpu_seconds": resources.get("cpu_seconds", 0.0),
            "aegis_cpu_ms_per_attack_request": round(cpu_ms_per_request, 4),
            "aegis_cpu_ms_per_attack_kb": round(cpu_ms_per_kb, 4),
        },
        "visitors": {"before": measured.before_visitors,
                     "during": run.stream.summary(measured.during_phase),
                     "after": measured.after_visitors},
        "recovery": measured.recovery,
        "normal_ceiling_ms": run.ceiling,
        "resources": resources,
        "used_inspection_reservations_peak": resources.get("peak_reservations", 0),
        "canary": {"before_and_after_leak_delta": measured.canary_leak_delta,
                   "during": measured.canary_during, "after": measured.canary_after},
        "passed_without_inspection": passed_without,
        "replica": {"crashed": bool(measured.replica_state.get("crashed")),
                    "state": measured.replica_state},
    }


def _inspection_fixed_problems(rows: list[dict]) -> list[str]:
    """Return the fixed inspection-benchmark invariants that failed."""
    hard: list[str] = []
    if not rows:
        hard.append("inspection benchmark produced no rows")
    for row in rows:
        label = f"{row.get('variant')}/{row.get('workload')}"
        if not row.get("all_succeeded"):
            hard.append(f"{label}: a legitimate request failed")
        if float(row.get("p99_ms", 0.0)) < float(row.get("p50_ms", 0.0)):
            hard.append(f"{label}: p50 is above p99")
    return hard


def _compare_inspection_rows(rows: list[dict], inspection: dict) -> list[str]:
    """Return pass-mark failures against the baseline reference rows."""
    reference = {(item["variant"], item["workload"]): item
                 for item in inspection.get("reference_rows") or []}
    failed: list[str] = []
    for row in rows:
        ref = reference.get((row.get("variant"), row.get("workload")))
        if ref is not None:
            _grade_inspection_row(row, ref, inspection, failed)
    return failed


def grade_inspection(report: dict, marks: dict) -> dict:
    """Grade benchmark 2 rows against the fixed invariants and pass marks."""
    rows = report.get("rows") or []
    inspection = (marks or {}).get("inspection") or {}
    return {"hard_failures": _inspection_fixed_problems(rows),
            "mark_failures": _compare_inspection_rows(rows, inspection)}


def _grade_inspection_row(row: dict, ref: dict, marks: dict, failed: list[str]) -> None:
    """Compare one inspection row with its baseline reference row."""
    label = f"{row.get('variant')}/{row.get('workload')}"
    fraction = marks.get("min_per_core_requests_per_second_fraction")
    base_rate = float(ref.get("per_core_requests_per_second", 0.0))
    if fraction and base_rate > 0 and float(row.get("per_core_requests_per_second", 0.0)) < base_rate * float(fraction):
        failed.append(f"{label}: per-core requests/s below {fraction:.0%} of baseline")
    multiple = marks.get("max_p99_ms_multiple")
    base_p99 = float(ref.get("p99_ms", 0.0))
    if multiple and base_p99 > 0 and float(row.get("p99_ms", 0.0)) > max(base_p99 * float(multiple), base_p99 + 1.0):
        failed.append(f"{label}: p99 latency above {multiple}x baseline")
    alloc_multiple = marks.get("max_allocated_bytes_per_request_multiple")
    base_alloc = float(ref.get("allocated_bytes_per_request", 0.0))
    if alloc_multiple and base_alloc > 0 and float(row.get("allocated_bytes_per_request", 0.0)) > base_alloc * float(alloc_multiple):
        failed.append(f"{label}: allocated bytes per request above {alloc_multiple}x baseline")


def grade_hostile(report: dict, marks: dict) -> dict:
    """Grade benchmark 3 phases against fixed marks and baseline pass marks."""
    hard: list[str] = []
    failed: list[str] = []
    phases = report.get("phases") or []
    if not phases:
        hard.append("hostile benchmark produced no phases")
    if (report.get("final_replica") or {}).get("crashed"):
        hard.append("Aegis replica crashed, restarted or was OOM-killed")
    sampler_error = report.get("metric_sampler_error")
    if sampler_error:
        hard.append(f"metric sampler stopped: {sampler_error}")
    hostile = (marks or {}).get("hostile") or {}
    for phase in phases:
        _grade_hostile_fixed(phase, hard)
        _grade_hostile_marks(phase, hostile, failed)
    return {"hard_failures": hard, "mark_failures": failed}


def _grade_hostile_fixed(phase: dict, hard: list[str]) -> None:
    """Apply the fixed marks, attack activity and visitor measurement checks."""
    label = str(phase.get("id", "phase"))
    if (phase.get("replica") or {}).get("crashed"):
        hard.append(f"{label}: Aegis crashed, restarted or was OOM-killed")
    if phase.get("passed_without_inspection"):
        hard.append(f"{label}: a Block-mode request passed without inspection")
    _grade_attack_activity(label, phase.get("attack") or {}, hard)
    during = (phase.get("visitors") or {}).get("during") or {}
    if int(during.get("requests", 0)) == 0:
        hard.append(f"{label}: no normal visitor requests were recorded during the attack")
    elif float(during.get("correct_ratio", 0.0)) < FIXED_NORMAL_CORRECT_RATIO_MIN:
        hard.append(f"{label}: normal visitor correct share below the fixed "
                    f"{FIXED_NORMAL_CORRECT_RATIO_MIN}")


def _grade_attack_activity(label: str, attack: dict, hard: list[str]) -> None:
    """Fail a phase whose attack components errored or sent no requests."""
    errors = [str(error) for error in attack.get("attack_errors") or []]
    if errors:
        hard.append(f"{label}: attack components failed: {'; '.join(errors)}")
    if int(attack.get("requests") or 0) == 0:
        components = [str(item) for item in attack.get("components") or []]
        named = ", ".join(components) if components else "none recorded"
        hard.append(f"{label}: attack recorded no requests (components: {named})")


def _phase_marks_for(hostile: dict, label: str) -> dict:
    """Return global marks overlaid with any phase-specific marks."""
    marks = dict(hostile.get("marks") or {})
    marks.update((hostile.get("phase_marks") or {}).get(label) or {})
    return marks


def _grade_visitor_marks(label: str, visitors: dict, marks: dict,
                         failed: list[str]) -> None:
    """Apply the normal-visitor correct-share and latency marks."""
    during = visitors.get("during") or {}
    before = visitors.get("before") or {}
    ratio_min = marks.get("normal_correct_ratio_min")
    if ratio_min is not None and float(during.get("correct_ratio", 0.0)) < float(ratio_min):
        failed.append(f"{label}: normal visitor correct share below {ratio_min}")
    p99_abs = marks.get("during_p99_ms_max")
    if p99_abs is not None and float(during.get("p99_ms", 0.0)) > float(p99_abs):
        failed.append(f"{label}: normal visitor p99 above {p99_abs} ms")
    multiple = marks.get("during_p99_multiple_of_before_max")
    before_p99 = float(before.get("p99_ms", 0.0))
    if multiple is not None and before_p99 > 0 \
            and float(during.get("p99_ms", 0.0)) > before_p99 * float(multiple):
        failed.append(f"{label}: normal visitor p99 above {multiple}x the before attack p99")


def _grade_recovery_mark(label: str, recovery: dict, marks: dict,
                         failed: list[str]) -> None:
    """Apply the recovery-time pass mark."""
    if not recovery.get("recovered"):
        if marks.get("require_recovery", True):
            failed.append(f"{label}: normal service did not recover within the bound")
        return
    limit = marks.get("recovery_seconds_max")
    if limit is not None and float(recovery.get("seconds", 0.0)) > float(limit):
        failed.append(f"{label}: recovery took longer than {limit} s")


def _grade_cost_marks(label: str, cost: dict, resources: dict, marks: dict,
                      failed: list[str]) -> None:
    """Apply the attacker-cost and memory pass marks."""
    request_max = marks.get("aegis_cpu_ms_per_attack_request_max")
    if request_max is not None \
            and float(cost.get("aegis_cpu_ms_per_attack_request", 0.0)) > float(request_max):
        failed.append(f"{label}: Aegis CPU per attack request above {request_max} ms")
    kb_max = marks.get("aegis_cpu_ms_per_attack_kb_max")
    if kb_max is not None and float(cost.get("aegis_cpu_ms_per_attack_kb", 0.0)) > float(kb_max):
        failed.append(f"{label}: Aegis CPU per attack KB above {kb_max} ms")
    rss_max = marks.get("peak_rss_mb_max")
    if rss_max is not None and float(resources.get("peak_rss_mb", 0.0)) > float(rss_max):
        failed.append(f"{label}: peak RSS above {rss_max} MiB")


def _grade_hostile_marks(phase: dict, hostile: dict, failed: list[str]) -> None:
    """Compare one hostile phase with the baseline pass marks."""
    label = str(phase.get("id", "phase"))
    marks = _phase_marks_for(hostile, label)
    _grade_visitor_marks(label, phase.get("visitors") or {}, marks, failed)
    _grade_recovery_mark(label, phase.get("recovery") or {}, marks, failed)
    _grade_cost_marks(label, phase.get("attacker_cost") or {},
                      phase.get("resources") or {}, marks, failed)


def _inspection_markdown(inspection: dict) -> list[str]:
    """Return the Markdown table lines for benchmark 2."""
    lines = ["## Inspection-heavy legitimate requests", "",
             "| Variant | Workload | Body bytes | Req/s per core | p50 ms | p99 ms | Allocated B/req |",
             "| --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for row in inspection["rows"]:
        lines.append(
            f"| {row['variant']} | {row['workload']} | {row['body_bytes']} | "
            f"{row['per_core_requests_per_second']} | {row['p50_ms']} | {row['p99_ms']} | "
            f"{row['allocated_bytes_per_request']} |")
    return lines + [""]


def _hostile_markdown(hostile: dict) -> list[str]:
    """Return the Markdown table lines for benchmark 3."""
    lines = ["## Hostile traffic with normal visitors", "",
             f"Baseline visitor p50/p99: {hostile['baseline']['p50_ms']} / "
             f"{hostile['baseline']['p99_ms']} ms; normal ceiling {hostile['normal_ceiling_ms']} ms.",
             "",
             "| Phase | Visitors correct during | During p50/p99 ms | After correct | After p99 ms | Recovery s | Aegis CPU s | Peak RSS MB | Reservations peak | CPU ms/request | CPU ms/KB | Uninspected |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
    for phase in hostile["phases"]:
        lines.append(_hostile_markdown_row(phase))
    return lines + [""]


def _hostile_markdown_row(phase: dict) -> str:
    """Return one Markdown table row for a hostile phase."""
    during = phase["visitors"]["during"]
    after = phase["visitors"]["after"]
    resources = phase["resources"]
    cost = phase["attacker_cost"]
    return (
        f"| {phase['id']} | {during['correct_ratio']} | {during['p50_ms']} / {during['p99_ms']} | "
        f"{after['correct_ratio']} | {after['p99_ms']} | {phase['recovery'].get('seconds')} | "
        f"{resources.get('cpu_seconds', 0)} | {resources.get('peak_rss_mb', 0)} | "
        f"{phase.get('used_inspection_reservations_peak', 0)} | "
        f"{cost['aegis_cpu_ms_per_attack_request']} | {cost['aegis_cpu_ms_per_attack_kb']} | "
        f"{'yes' if phase['passed_without_inspection'] else 'no'} |")


def _left_out_markdown(payload: dict) -> list[str]:
    """Render the parts left out because an image does not support them."""
    left_out = payload.get("left_out") or []
    if not left_out:
        return []
    lines = ["", "## Left out (not counted as passed)", ""]
    for item in left_out:
        lines.append(f"- `{item.get('part')}`: {item.get('reason')}")
    return lines


def _text_value(value) -> str:
    """Return a value as text, or an empty string when absent."""
    if value is None:
        return ""
    return str(value)


def _mark_value(value) -> str:
    """Format one pass-mark value for the report."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _marks_summary(mark_map: dict) -> str:
    """Return a sorted, comma-separated rendering of one mark mapping."""
    return ", ".join(f"{key}={_mark_value(mark_map[key])}" for key in sorted(mark_map))


def _mapping_value(value) -> dict:
    """Return a value as a new mapping, or an empty mapping when it is not one."""
    if isinstance(value, dict):
        return dict(value)
    return {}


def _run_ids(runs) -> list[str]:
    """Return the run identifiers recorded in a baseline's runs list."""
    if not isinstance(runs, list):
        return []
    ids: list[str] = []
    for item in runs:
        value = item.get("id") if isinstance(item, dict) else item
        if value is not None:
            ids.append(str(value))
    return ids


def _marks_provenance(marks: dict) -> dict:
    """Return the baseline's recorded origin and runner fields."""
    if not isinstance(marks, dict):
        return {}
    return {
        "profile": _text_value(marks.get("profile")),
        "runner": _mapping_value(marks.get("runner")),
        "capture": _text_value(marks.get("capture")),
        "date": _text_value(marks.get("date")),
        "source_revision": _text_value(marks.get("source_revision")),
        "run_ids": _run_ids(marks.get("runs")),
        "host": _mapping_value(marks.get("host")),
    }


def _marks_profile_text(provenance: dict) -> str:
    """Return the runner-class and processor names of the marks profile."""
    parts: list[str] = []
    profile = _text_value(provenance.get("profile"))
    if profile:
        parts.append(profile)
    runner = provenance.get("runner") or {}
    for key in ("class", "workflow"):
        value = _text_value(runner.get(key))
        if value and value not in parts:
            parts.append(value)
    if runner.get("available_cpus"):
        parts.append(f"{runner['available_cpus']} processors")
    return ", ".join(parts)


def _marks_origin_text(provenance: dict) -> str:
    """Return where the marks were measured and how many runs they come from."""
    parts: list[str] = []
    if provenance.get("capture"):
        parts.append(provenance["capture"])
    host = provenance.get("host") or {}
    if host:
        parts.append(f"measured on {host.get('cpu_model', 'unknown')}, "
                     f"{host.get('available_cpus', 'unknown')} processors, "
                     f"{host.get('platform', 'unknown')}")
    if provenance.get("run_ids"):
        parts.append("runs " + ", ".join(provenance["run_ids"]))
    if provenance.get("source_revision"):
        parts.append("commit " + provenance["source_revision"])
    if provenance.get("date"):
        parts.append("date " + provenance["date"])
    return "; ".join(parts)


def _inspection_marks_line(inspection: dict) -> str:
    """Return the rendered inspection pass marks, or an empty string."""
    keys = ("min_per_core_requests_per_second_fraction",
            "max_p99_ms_multiple",
            "max_allocated_bytes_per_request_multiple")
    marks = {key: inspection[key] for key in keys if key in inspection}
    if not marks:
        return ""
    reference = len(inspection.get("reference_rows") or [])
    text = "Inspection marks: " + _marks_summary(marks)
    if reference:
        text += f"; reference rows={reference}"
    return text


def _hostile_marks_lines(hostile: dict) -> list[str]:
    """Return the rendered global and per-phase hostile pass marks."""
    global_marks = _mapping_value(hostile.get("marks"))
    phase_marks = _mapping_value(hostile.get("phase_marks"))
    lines: list[str] = []
    if global_marks:
        lines.append("Global hostile marks: " + _marks_summary(global_marks))
    if phase_marks:
        lines += ["", "| Phase | Effective hostile marks |", "| --- | --- |"]
        for phase in sorted(phase_marks):
            effective = dict(global_marks)
            effective.update(_mapping_value(phase_marks[phase]))
            lines.append(f"| {phase} | {_marks_summary(effective)} |")
    return lines


def _pass_marks_markdown(marks: dict) -> list[str]:
    """Render the effective pass marks carried by the loaded baseline."""
    if not marks:
        return []
    body: list[str] = []
    inspection_line = _inspection_marks_line(_mapping_value(marks.get("inspection")))
    if inspection_line:
        body.append(inspection_line)
    body += _hostile_marks_lines(_mapping_value(marks.get("hostile")))
    if not body:
        return []
    return ["", "## Pass marks", ""] + body + [""]


def _report_header_lines(meta: dict) -> list[str]:
    """Return the report's heading and metadata lines."""
    lines = ["# Traffic benchmark report", "",
             f"- Mode: {meta['mode']}",
             f"- Image: {meta['image']} ({meta.get('image_id', 'unknown')})",
             f"- Source revision: {meta['source_revision']}",
             f"- Host: {meta['host']['cpu_model']}, {meta['host']['available_cpus']} CPUs, {meta['host']['platform']}",
             f"- Processors: {meta['host']['available_cpus']}",
             f"- Pass marks: {meta.get('baseline', 'none')}"]
    if meta.get("marks_profile"):
        lines.append(f"- Marks profile: {meta['marks_profile']}")
    if meta.get("marks_origin"):
        lines.append(f"- Marks origin: {meta['marks_origin']}")
    lines.append("")
    return lines


def write_reports(out_dir: Path, meta: dict, payload: dict) -> None:
    """Write the JSON report and the Markdown results document."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "traffic-benchmark-report.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    lines = _report_header_lines(meta)
    if payload.get("inspection"):
        lines += _inspection_markdown(payload["inspection"])
    if payload.get("hostile"):
        lines += _hostile_markdown(payload["hostile"])
    lines += _pass_marks_markdown(payload.get("marks") or {})
    lines += _left_out_markdown(payload)
    grading = payload.get("grading") or {}
    lines += ["## Grading", "",
              "- Hard failures: " + ("; ".join(grading.get("hard_failures") or []) or "none"),
              "- Pass-mark failures: " + ("; ".join(grading.get("mark_failures") or []) or "none"),
              ""]
    (out_dir / "traffic-benchmark-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _prepare_meta(args, baseline_path: Path | None, marks: dict | None = None) -> dict:
    """Build the image when asked and return the report metadata."""
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {args.image}", flush=True)
        rx.run_command(["docker", "build", "-t", args.image, str(ROOT)], timeout=1800)
    image_id, _ = _image_info(args.image)
    revision = rx.run_command(["git", "-C", str(ROOT), "rev-parse", "HEAD"], timeout=30).strip()
    provenance = _marks_provenance(marks or {})
    return {
        "mode": "short" if args.short else "long", "benchmark": args.benchmark,
        "short_windows": getattr(args, "short_windows", "standard"),
        "image": args.image, "image_id": image_id, "source_revision": revision,
        "host": _host_info(), "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "baseline": baseline_path.name if baseline_path else "none",
        "marks_profile": _marks_profile_text(provenance),
        "marks_origin": _marks_origin_text(provenance),
        "marks_provenance": provenance,
        "command": _command_line(args),
    }


def _command_line(args) -> str:
    """Return the displayed command line for the report metadata."""
    command = "python3 tests/traffic-benchmark.py"
    if args.short:
        command += " --short"
    profile = getattr(args, "short_windows", "standard")
    if profile != "standard":
        command += f" --short-windows {profile}"
    return command


def _selected_hosts(args) -> list[str]:
    """Return the certificate hostnames the requested benchmarks need."""
    hosts: list[str] = []
    if args.benchmark in ("inspection", "both"):
        hosts += [lib.VARIANT_HOSTS[variant] for variant in lib.INSPECTION_VARIANTS]
    if args.benchmark in ("hostile", "both"):
        hosts += [lib.HOSTILE_HOST, rx.SITE_HOST]
    if not getattr(args, "capabilities", ""):
        hosts.append(image_capabilities.PROBE_HOST)
    return sorted(set(hosts))


def _capabilities_for_run(api: lib.BenchmarkAPI, args, cert_id: int) -> dict:
    """Load the shared capability file or probe this image's management API."""
    shared = getattr(args, "capabilities", "")
    if shared:
        return image_capabilities.load_capabilities(Path(shared))
    probe_site = lib.create_site(api, "Traffic benchmark capability probe",
                                 [image_capabilities.PROBE_HOST], cert_id)
    try:
        call = image_capabilities.raw_call(api)
        capabilities = image_capabilities.normalize_capabilities({})
        capabilities.update(image_capabilities.probe_capabilities(
            call, "", probe_site, include=("policy", "contract_import")))
    finally:
        api.request("DELETE", f"/api/sites/{probe_site}")
    return capabilities


def _run_with_stack(stack: lib.BenchmarkStack, args, payload: dict,
                    stages: dict) -> None:
    """Configure the isolated stack and run the requested benchmarks."""
    started = time.monotonic()
    api = lib.BenchmarkAPI(stack, "app")
    _setup_admin(stack, api)
    cert_id = lib.upload_certificate(api, _selected_hosts(args), stack.temp / "certs")
    subnet = lib.docker_subnet(stack)
    baseline_view = _baseline_view(api)
    capabilities = _capabilities_for_run(api, args, cert_id)
    plan = lib.inspection_plan(capabilities, bool(args.short))
    payload["left_out"] = list(plan["left_out"])
    payload["capabilities"] = {key: capabilities.get(key) for key in
                               ("dashboard_layout", "declaration_content_types",
                                "declaration_import_hosts", "api_contract_import",
                                "api_contract_enforcement", "policy_selection",
                                "policy_rule_limit", "community_follow_rules", "images")}
    for item in payload["left_out"]:
        print(f"LEFT OUT: {item['part']} — {item['reason']}", flush=True)
    hostile_site = 0
    if args.benchmark in ("hostile", "both") and plan["hostile_supported"]:
        hostile_site = _setup_hostile_site(api, cert_id, subnet, baseline_view,
                                           community_selection=plan["community_selection"])
    stages["api_and_hostile_setup"] = round(time.monotonic() - started, 1)
    if args.benchmark in ("inspection", "both"):
        started = time.monotonic()
        sites, policies = _setup_inspection_sites(api, cert_id, subnet, baseline_view, plan)
        stages["inspection_setup"] = round(time.monotonic() - started, 1)
        started = time.monotonic()
        payload["inspection"] = run_inspection_benchmark(stack, api, sites, args, plan)
        payload["inspection"]["policies"] = policies
        stages["inspection_run"] = round(time.monotonic() - started, 1)
    if args.benchmark in ("hostile", "both") and plan["hostile_supported"]:
        started = time.monotonic()
        payload["hostile"] = run_hostile_benchmark(stack, api, hostile_site, args)
        stages["hostile_run"] = round(time.monotonic() - started, 1)


def _grade_payload(payload: dict, marks: dict) -> dict:
    """Grade every benchmark present in the payload."""
    hard: list[str] = []
    failed: list[str] = []
    for key, grader in (("inspection", grade_inspection), ("hostile", grade_hostile)):
        if key not in payload:
            continue
        graded = grader(payload[key], marks)
        hard += graded["hard_failures"]
        failed += graded["mark_failures"]
    return {"hard_failures": hard, "mark_failures": failed,
            "left_out": [str(item.get("part")) for item in payload.get("left_out") or []]}


def execute(args, baseline_path: Path | None, marks: dict) -> int:
    """Run the requested benchmarks and return the process exit code."""
    started = time.monotonic()
    out_dir = Path(args.out).resolve()
    meta = _prepare_meta(args, baseline_path, marks)
    payload: dict = {"meta": meta}
    if marks:
        payload["marks"] = marks
    started_stack = time.monotonic()
    with lib.open_benchmark_stack(args.image) as stack:
        stages = {"stack_up": round(time.monotonic() - started_stack, 1)}
        _run_with_stack(stack, args, payload, stages)
    payload["meta"]["stage_seconds"] = stages
    grading = _grade_payload(payload, marks)
    payload["grading"] = grading
    payload["elapsed_s"] = round(time.monotonic() - started, 1)
    write_reports(out_dir, meta, payload)
    hard, failed = grading["hard_failures"], grading["mark_failures"]
    print(f"report: {out_dir / 'traffic-benchmark-report.md'} (hard {len(hard)}, "
          f"mark failures {len(failed)}, {payload['elapsed_s']} s)", flush=True)
    return 1 if hard or failed else 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the benchmarks, and exit nonzero on a failure."""
    parser = build_parser()
    if len(sys.argv) == 1 and argv is None:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    if not args.image:
        parser.error("--image must name an Aegis image tag")
    if args.short_workload and not args.short:
        parser.error("--short-workload requires --short")
    if args.short_windows != "standard" and not args.short:
        parser.error("--short-windows requires --short")
    try:
        _resolve_short_workloads(args.short_workload)
    except ValueError as error:
        parser.error(str(error))
    if args.capabilities:
        try:
            image_capabilities.load_capabilities(Path(args.capabilities))
        except ValueError as error:
            parser.error(str(error))
    baseline_path = _baseline_path(args, parser)
    try:
        marks = _load_marks(baseline_path)
    except RuntimeError as error:
        parser.error(str(error))
    return execute(args, baseline_path, marks)


if __name__ == "__main__":
    sys.exit(main())
