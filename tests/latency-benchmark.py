"""Drive the Go load generator for the container speed test.

``tests/container-smoke.py`` imports this module when AEGIS_BENCHMARK_REPORT is
set. It builds ``tests/loadgen`` once and runs the four normal request shapes
(tiny GET, page GET, login form, JSON order) against each measured service.
Every result carries its throughput, p50, p95 and p99 latency, and the direct
upstream result for the same shape is attached as the client limit so a
client-bound run is visible beside every gateway figure.

``measure()`` is the shared Python latency client that
``tests/api-contract-benchmark.py`` imports for its interleaved contract
phases.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import subprocess
import time
from pathlib import Path
from typing import Any, NamedTuple

DEPENDENCIES: list[str] = []

WORKLOADS: tuple[str, ...] = ("tiny_get", "page_get", "login_form", "json_order")
DEFAULT_REQUESTS = 16000
DEFAULT_CONCURRENCY = 16
BUILD_TIMEOUT_SECONDS = 300
RUN_TIMEOUT_SECONDS = 600
EXPECTED_BODY = "container verified upstream"
LATE_PHASES: tuple[str, ...] = (
    "gateway_crs_baseline",
    "gateway_contract_observe",
    "gateway_contract_enforce",
)
MAX_REPEATS = 100
NUMERIC_FIELDS = ("requests", "concurrency", "seconds", "requests_per_second",
                  "mean_ms", "p50_ms", "p95_ms", "p99_ms")


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


def measure(port, requests=64000, concurrency=16, host="container.example.com"):
    def client(count):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        samples = []
        try:
            for _ in range(count):
                start = time.perf_counter_ns()
                conn.request("GET", "/healthy", headers={"Host": host, "User-Agent": "Aegis-benchmark", "Accept": "text/plain"})
                response = conn.getresponse()
                body = response.read()
                samples.append((time.perf_counter_ns() - start) / 1e6)
                if response.status != 200 or body != b"container verified upstream":
                    raise RuntimeError("Benchmark returned an unexpected response")
        finally:
            conn.close()
        return samples

    client(50)  # Warm up connections and snapshot code before measuring.
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(client, [requests // concurrency] * concurrency))
    seconds = time.perf_counter() - start
    samples = sorted(value for part in results for value in part)
    percentile = lambda fraction: samples[min(len(samples) - 1, math.ceil(len(samples) * fraction) - 1)]
    return {"requests": len(samples), "concurrency": concurrency, "seconds": round(seconds, 3), "requests_per_second": round(len(samples) / seconds, 1), "mean_ms": round(sum(samples)/len(samples),3), "p50_ms": round(percentile(.5), 3), "p95_ms": round(percentile(.95), 3), "p99_ms": round(percentile(.99), 3)}


class MeasureConfig(NamedTuple):
    """Everything one phase measurement needs."""

    loadgen: Path
    port: int
    host: str
    workloads: tuple[str, ...]
    requests: int
    concurrency: int


def build_loadgen(root: Path, destination: Path) -> Result:
    """Build the Go load generator from the repository into destination."""
    argv = ["go", "build", "-o", str(destination), "./tests/loadgen"]
    try:
        completed = subprocess.run(argv, cwd=root, text=True, capture_output=True,
                                   check=False, timeout=BUILD_TIMEOUT_SECONDS)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not build the load generator: {error}")
    if completed.returncode != 0:
        detail = completed.stderr[-2000:].strip()
        return Result(False, None, f"load generator build exited {completed.returncode}: {detail}")
    return Result(True, destination, None)


def parse_phase_order(raw: str | None) -> Result:
    """Parse the late-phase order override into a unique list of phase names."""
    if raw is None or not raw.strip():
        return Result(True, list(LATE_PHASES), None)
    names = [part.strip() for part in raw.split(",")]
    if any(not name for name in names):
        return Result(False, None, "phase order contains an empty entry")
    if len(set(names)) != len(names):
        return Result(False, None, "phase order names a phase more than once")
    unknown = [name for name in names if name not in LATE_PHASES]
    if unknown:
        return Result(False, None, f"unknown benchmark phase {unknown[0]}")
    return Result(True, names, None)


def parse_repeats(raw: str | None) -> Result:
    """Parse the repeat count for the late phase sequence."""
    if raw is None or not raw.strip():
        return Result(True, 1, None)
    try:
        repeats = int(raw.strip())
    except ValueError:
        return Result(False, None, "repeat count must be a positive integer")
    if repeats < 1 or repeats > MAX_REPEATS:
        return Result(False, None, f"repeat count must be between 1 and {MAX_REPEATS}")
    return Result(True, repeats, None)


def validate_workloads(workloads: tuple[str, ...]) -> Result:
    """Refuse an empty, unknown or duplicated workload list."""
    if not workloads:
        return Result(False, None, "at least one workload is required")
    if len(workloads) > len(WORKLOADS):
        return Result(False, None, "too many workloads were named")
    if len(set(workloads)) != len(workloads):
        return Result(False, None, "a workload is listed more than once")
    unknown = [name for name in workloads if name not in WORKLOADS]
    if unknown:
        return Result(False, None, f"unknown workload {unknown[0]}")
    return Result(True, workloads, None)


def validate_numeric_fields(measurement: dict, workload: str) -> Result:
    """Check the required numeric fields of one load generator measurement."""
    for field in NUMERIC_FIELDS:
        value = measurement.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            return Result(False, None, f"{workload} field {field} is not a finite non-negative number")
    if measurement["requests_per_second"] <= 0:
        return Result(False, None, f"{workload} reported no throughput")
    if measurement["p50_ms"] > measurement["p99_ms"]:
        return Result(False, None, f"{workload} p50 is above p99")
    return Result(True, measurement, None)


def validate_measurement(measurement: Any, workload: str, requests: int) -> Result:
    """Validate one load generator JSON measurement and return it."""
    if not isinstance(measurement, dict):
        return Result(False, None, f"{workload} measurement is not a JSON object")
    if measurement.get("workload") != workload:
        return Result(False, None,
                      f"measurement named {measurement.get('workload')!r}, want {workload}")
    if measurement.get("requests") != requests:
        return Result(False, None,
                      f"{workload} returned {measurement.get('requests')} requests, want {requests}")
    return validate_numeric_fields(measurement, workload)


def measure_one(config: MeasureConfig, workload: str) -> Result:
    """Run the load generator for one workload in config."""
    if config.port < 1 or config.port > 65535:
        return Result(False, None, f"port {config.port} is outside 1-65535")
    if not config.host:
        return Result(False, None, "host header is required")
    if config.requests < 1 or config.concurrency < 1:
        return Result(False, None, "requests and concurrency must be positive")
    argv = [
        str(config.loadgen), "-addr", f"127.0.0.1:{config.port}", "-host", config.host,
        "-workload", workload, "-requests", str(config.requests),
        "-concurrency", str(config.concurrency), "-expect-body", EXPECTED_BODY,
    ]
    try:
        completed = subprocess.run(argv, text=True, capture_output=True,
                                   check=False, timeout=RUN_TIMEOUT_SECONDS)
    except (subprocess.SubprocessError, OSError) as error:
        return Result(False, None, f"could not run the load generator: {error}")
    if completed.returncode != 0:
        detail = completed.stderr[-2000:].strip()
        return Result(False, None,
                      f"load generator for {workload} exited {completed.returncode}: {detail}")
    try:
        measurement = json.loads(completed.stdout)
    except ValueError as error:
        return Result(False, None, f"load generator for {workload} wrote invalid JSON: {error}")
    return validate_measurement(measurement, workload, config.requests)


def measure_phase(config: MeasureConfig) -> Result:
    """Measure every workload in one phase and return them keyed by workload."""
    checked = validate_workloads(config.workloads)
    if not checked.status:
        return checked
    results: dict[str, dict[str, Any]] = {}
    for workload in config.workloads:
        measured = measure_one(config, workload)
        if not measured.status:
            return measured
        results[workload] = measured.output
    return Result(True, results, None)


def attach_client_limits(phases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return phases with the direct upstream throughput added beside every result."""
    limits: dict[str, float] = {}
    for phase in phases:
        if phase.get("name") != "direct_upstream":
            continue
        for workload, measurement in phase.get("workloads", {}).items():
            rate = float(measurement.get("requests_per_second", 0))
            if rate > limits.get(workload, 0.0):
                limits[workload] = rate
    if not limits:
        raise ValueError("the direct_upstream phase is missing, so no client limit is known")
    attached: list[dict[str, Any]] = []
    for phase in phases:
        workloads: dict[str, dict[str, Any]] = {}
        for workload, measurement in phase.get("workloads", {}).items():
            if workload not in limits:
                raise ValueError(f"no direct upstream client limit for {workload}")
            updated = dict(measurement)
            updated["client_limit_requests_per_second"] = round(limits[workload], 1)
            workloads[workload] = updated
        updated_phase = dict(phase)
        updated_phase["workloads"] = workloads
        attached.append(updated_phase)
    return attached


def format_table(phases: list[dict[str, Any]]) -> str:
    """Render a compact table of every phase/workload result and its client limit."""
    header = "phase\trepeat\tworkload\treq/s\tp50 ms\tp99 ms\tclient limit req/s"
    lines = [header]
    for phase in phases:
        for workload, measurement in phase.get("workloads", {}).items():
            lines.append(
                f"{phase.get('name', '')}\t{phase.get('repeat', 0)}\t{workload}\t"
                f"{measurement.get('requests_per_second', 0)}\t"
                f"{measurement.get('p50_ms', 0)}\t{measurement.get('p99_ms', 0)}\t"
                f"{measurement.get('client_limit_requests_per_second', 0)}"
            )
    return "\n".join(lines)
