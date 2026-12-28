"""Flood scenarios and measurements for the flood test harness (issue #918).

The catalogue covers single-address, distributed under-limit and distributed
over-limit floods across IPv4 and IPv6, HTTP and HTTPS, and kept-alive
connections versus a new connection per request, plus one mixed flood of cheap
requests, costly inspection requests and slow connections. Each scenario runs
against the attacked application while normal visitors use it and the other
application, and records resource use, database growth, lost logs, recovery
time and control-plane availability.
"""

import base64
import collections
import http.client
import socket
import threading
import time

import flood_test_lib as lib
from flood_test_lib import ATTACKED_HOST, COSTLY_PATH, OTHER_HOST, VISITOR_PATH

POLICY_LIMITS = {
    "client_requests_per_second": 20,
    "client_burst": 60,
    "site_requests_per_second": 120,
    "site_burst": 240,
}
APP_MEMORY_LIMIT_MB = 2048.0
ATTACKED_VISITORS = (("http", "203.0.113.201"), ("https", "2001:db8:ffff::11"))
OTHER_VISITORS = (("http", "203.0.113.202"), ("https", "2001:db8:ffff::12"))
CANARY_IDENTITY = "203.0.113.203"
WARM_IDENTITIES = {"attacked": "203.0.113.205", "other": "203.0.113.206"}
GOALS = {
    "other_app_ok_ratio_min": 0.99,
    "other_app_p95_ms_max": 1000.0,
    "single_attacked_ok_ratio_min": 0.90,
    "single_attacked_p95_ms_max": 1000.0,
    "distributed_visitor_errors_max": 0,
    "control_plane_failures_max": 0,
    "control_plane_p95_ms_max": 2000.0,
    "memory_peak_mb_max": 1024.0,
    "lost_log_entries_max": 0,
    "recovery_seconds_max": 5.0,
    "canary_leaks_max": 0,
}
MATRIX_SHAPES = {
    "single-address": {"addresses": 1, "rps": 100.0, "workers": 4, "workers_new": 8},
    "many-under-limit": {"addresses": 20, "rps": 18.0, "workers": 1, "workers_new": 4},
    "many-over-limit": {"addresses": 8, "rps": 40.0, "workers": 1, "workers_new": 4},
}
MATRIX_FAMILIES = ("ipv4", "ipv6")
MATRIX_SCHEMES = ("http", "https")
MATRIX_CONNECTIONS = ("keep-alive", "new")
SHORT_MATRIX = {
    ("single-address", "ipv4", "http", "keep-alive"),
    ("single-address", "ipv6", "https", "new"),
    ("many-under-limit", "ipv4", "https", "new"),
    ("many-under-limit", "ipv6", "http", "keep-alive"),
    ("many-over-limit", "ipv4", "https", "keep-alive"),
    ("many-over-limit", "ipv6", "http", "new"),
}
SHAPE_LABELS = {
    "single-address": "One-address flood",
    "many-under-limit": "Many addresses under their own limit",
    "many-over-limit": "Many addresses over their own limit",
    "mixed": "Mixed flood of cheap, costly and slow traffic",
}
_layer = b"<script>alert(1)</script>"
for _round in range(6):
    _layer = base64.b64encode(_layer)
COSTLY_VALUE = _layer.decode()
COSTLY_QUERY = "&".join(f"p{index}={COSTLY_VALUE}" for index in range(20))


class AttackGroup:
    """One flood stream: identities, method of connection, request kind and rate."""

    def __init__(self, identities: list[str], scheme: str, connection: str, kind: str,
                 rps_per_identity: float, workers_per_identity: int = 1) -> None:
        if not identities or scheme not in ("http", "https") or kind not in ("cheap", "costly"):
            raise ValueError("attack group needs identities, a valid scheme and a request kind")
        if connection not in ("keep-alive", "new") or rps_per_identity <= 0 or workers_per_identity < 1:
            raise ValueError("attack group needs a positive rate, a connection mode and workers")
        self.identities = identities
        self.scheme = scheme
        self.connection = connection
        self.kind = kind
        self.rps_per_identity = rps_per_identity
        self.workers_per_identity = workers_per_identity

    def total_rps(self) -> float:
        """Return the target request rate for the whole group."""
        return len(self.identities) * self.rps_per_identity


class Scenario:
    """One flood scenario and its measurement window."""

    def __init__(self, scenario_id: str, shape: str, family: str, scheme: str, connection: str,
                 groups: list[AttackGroup], recovery_identity: str, recovery_scheme: str,
                 slow_http: int = 0, slow_tls: int = 0,
                 hold_short: float = 5.0, hold_long: float = 10.0) -> None:
        self.id = scenario_id
        self.shape = shape
        self.family = family
        self.scheme = scheme
        self.connection = connection
        self.groups = groups
        self.recovery_identity = recovery_identity
        self.recovery_scheme = recovery_scheme
        self.slow_http = slow_http
        self.slow_tls = slow_tls
        self.hold_short = hold_short
        self.hold_long = hold_long
        self.title = self._title()

    def _title(self) -> str:
        """Return a plain-language scenario title."""
        label = SHAPE_LABELS[self.shape]
        if self.shape == "mixed":
            return label
        return (f"{label}: {self.scheme.upper()} over {self.family.upper()}, "
                + ("new connection per request" if self.connection == "new" else "kept-alive connections"))

    def hold(self, short: bool) -> float:
        """Return the flood duration for the selected mode."""
        return self.hold_short if short else self.hold_long

    def target_rps(self) -> float:
        """Return the total target request rate across every attack group."""
        return sum(group.total_rps() for group in self.groups)


def _matrix_scenario(ipv4_pool: lib.DocAddressPool, ipv6_pool: lib.DocAddressPool,
                     shape: str, family: str, scheme: str, connection: str) -> Scenario:
    """Build one matrix scenario, allocating distinct client addresses for it."""
    settings = MATRIX_SHAPES[shape]
    pool = ipv4_pool if family == "ipv4" else ipv6_pool
    identities = pool.take(settings["addresses"])
    recovery = pool.take(1)[0]
    workers = settings["workers"] if connection == "keep-alive" else settings["workers_new"]
    group = AttackGroup(identities, scheme, connection, "cheap",
                        settings["rps"], workers)
    return Scenario(f"flood.{shape}.{family}.{scheme}.{connection}", shape, family, scheme,
                    connection, [group], recovery, scheme)


def _mixed_scenario(ipv4_pool: lib.DocAddressPool, ipv6_pool: lib.DocAddressPool) -> Scenario:
    """Build the mixed flood: cheap, costly and slow traffic together."""
    cheap = AttackGroup(ipv4_pool.take(12), "http", "keep-alive", "cheap", 15.0, 1)
    costly = AttackGroup(ipv6_pool.take(6), "https", "new", "costly", 8.0, 2)
    recovery = ipv4_pool.take(1)[0]
    return Scenario("flood.mixed", "mixed", "both", "both", "both", [cheap, costly], recovery,
                    "http", slow_http=40, slow_tls=20, hold_short=6.0, hold_long=10.0)


def catalogue(short: bool) -> list[Scenario]:
    """Return the long matrix and mixed scenarios, or the short covering subset."""
    ipv4_pool = lib.DocAddressPool("ipv4")
    ipv6_pool = lib.DocAddressPool("ipv6")
    scenarios = []
    for shape in ("single-address", "many-under-limit", "many-over-limit"):
        for family in MATRIX_FAMILIES:
            for scheme in MATRIX_SCHEMES:
                for connection in MATRIX_CONNECTIONS:
                    combo = (shape, family, scheme, connection)
                    if short and combo not in SHORT_MATRIX:
                        continue
                    scenarios.append(_matrix_scenario(ipv4_pool, ipv6_pool, *combo))
    scenarios.append(_mixed_scenario(ipv4_pool, ipv6_pool))
    return scenarios


def costly_path(index: int) -> str:
    """Return the costly inspection path: twenty six-layer Base64 query values."""
    return f"{COSTLY_PATH}?{COSTLY_QUERY}&id={index}"


def cheap_path(index: int) -> str:
    """Return a small ordinary request path."""
    return f"{VISITOR_PATH}&id={index}"


class FloodSender(threading.Thread):
    """Sends one identity's paced flood requests, kept-alive or fresh connections."""

    def __init__(self, scenario_id: str, group: AttackGroup, identity: str, worker: int,
                 app, host: str, stop_event: threading.Event, timeout: float = 3.0) -> None:
        super().__init__(daemon=True)
        self.scenario_id = scenario_id
        self.group = group
        self.identity = identity
        self.worker = worker
        self.app = app
        self.host = host
        self.stop_event = stop_event
        self.timeout = timeout
        self.attempts = 0
        self.statuses: collections.Counter[int] = collections.Counter()
        self.errors: collections.Counter[str] = collections.Counter()

    def _send_one(self, client: lib.FloodConnection, index: int) -> None:
        """Send one flood request and record its status or transport error."""
        path = costly_path(index) if self.group.kind == "costly" else cheap_path(index)
        headers = {"Host": self.host, "User-Agent": "Aegis-flood-attacker/1.0",
                   "Accept": "*/*", "X-Forwarded-For": self.identity,
                   "X-Flood-Id": f"{self.scenario_id}-{self.worker}-{index}"}
        fresh = self.group.connection == "new"
        headers["Connection"] = "close" if fresh else "keep-alive"
        self.attempts += 1
        try:
            status, _ = client.request("GET", path, headers, fresh=fresh)
            self.statuses[status] += 1
        except (OSError, http.client.HTTPException) as error:
            self.errors[type(error).__name__] += 1

    def run(self) -> None:
        """Pace requests at the group rate until the stop event is set."""
        port = self.app.https_port if self.group.scheme == "https" else self.app.http_port
        client = lib.FloodConnection(port, self.group.scheme, self.host, timeout=self.timeout)
        rate = self.group.rps_per_identity / self.group.workers_per_identity
        interval = 1.0 / rate
        next_send = time.monotonic()
        index = 0
        try:
            while not self.stop_event.is_set():
                wait = next_send - time.monotonic()
                if wait > 0:
                    if self.stop_event.wait(min(wait, 0.05)):
                        break
                    continue
                self._send_one(client, index)
                index += 1
                next_send += interval
                now = time.monotonic()
                if next_send < now:
                    next_send = now
        finally:
            client.close()


class SlowConnectionFlood:
    """Holds slow-header HTTP and partial-TLS connections open during a mixed flood."""

    def __init__(self, http_port: int, https_port: int, host: str,
                 http_count: int, tls_count: int) -> None:
        self.http_port = http_port
        self.https_port = https_port
        self.host = host
        self.http_count = http_count
        self.tls_count = tls_count
        self.http_opened = 0
        self.tls_opened = 0
        self.errors = 0
        self._sockets: list[socket.socket] = []

    def start(self) -> None:
        """Open each slow connection and send a partial request or ClientHello."""
        partial_head = (f"GET /flood/slow HTTP/1.1\r\nHost: {self.host}\r\n"
                        "User-Agent: Aegis-flood-slow/1.0\r\nX-Pad: ").encode()
        partial_tls = bytes.fromhex("16030100f5010000f10303") + b"\x11" * 16
        for _ in range(self.http_count):
            if self._open(self.http_port, partial_head):
                self.http_opened += 1
        for _ in range(self.tls_count):
            if self._open(self.https_port, partial_tls):
                self.tls_opened += 1

    def _open(self, port: int, payload: bytes) -> bool:
        """Open one socket, send the partial bytes and keep it in the held list."""
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.settimeout(5)
            sock.sendall(payload)
            self._sockets.append(sock)
            return True
        except OSError:
            self.errors += 1
            return False

    def stop(self) -> None:
        """Close every held slow connection."""
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()

    def summary(self) -> dict:
        """Return opened counts and open errors."""
        return {"http_opened": self.http_opened, "tls_opened": self.tls_opened,
                "errors": self.errors}


def merge_senders(senders: list[FloodSender]) -> dict:
    """Combine every sender's attempts, statuses and transport errors."""
    statuses: collections.Counter[int] = collections.Counter()
    errors: collections.Counter[str] = collections.Counter()
    attempts = 0
    for sender in senders:
        attempts += sender.attempts
        statuses.update(sender.statuses)
        errors.update(sender.errors)
    return {
        "attempts": attempts,
        "statuses": {str(key): value for key, value in sorted(statuses.items())},
        "errors": dict(errors.most_common(5)),
        "error_total": sum(errors.values()),
    }


def _peak_cores(samples: list[tuple[float, dict[str, float]]], pre: dict[str, float],
                pre_time: float, post: dict[str, float], post_time: float) -> float:
    """Return the highest CPU-core average between two consecutive metric samples."""
    points = [(pre_time, float(pre.get("process_cpu_seconds_total", 0.0)))]
    points += [(stamp, float(metrics.get("process_cpu_seconds_total", 0.0)))
               for stamp, metrics in samples]
    points.append((post_time, float(post.get("process_cpu_seconds_total", 0.0))))
    points.sort(key=lambda item: item[0])
    peak = 0.0
    for (first_t, first_cpu), (second_t, second_cpu) in zip(points, points[1:]):
        elapsed = second_t - first_t
        if elapsed >= 0.05 and second_cpu >= first_cpu:
            peak = max(peak, (second_cpu - first_cpu) / elapsed)
    return round(peak, 3)


def resource_summary(pre: dict[str, float], pre_time: float, post: dict[str, float],
                     post_time: float, metric_sampler: lib.MetricSampler,
                     connection_sampler: lib.ConnectionSampler, flood_seconds: float) -> dict:
    """Summarise peak memory, CPU, goroutines, file descriptors and open connections."""
    samples = metric_sampler.samples
    window = [metrics for stamp, metrics in samples if pre_time - 0.4 <= stamp <= post_time + 0.4]
    merged = [pre] + window + [post]

    def peak(name: str) -> float:
        return max((sample.get(name, 0.0) for sample in merged), default=0.0)

    cpu = max(0.0, float(post.get("process_cpu_seconds_total", 0.0))
              - float(pre.get("process_cpu_seconds_total", 0.0)))
    start_before = float(pre.get("process_start_time_seconds", 0.0))
    start_after = float(post.get("process_start_time_seconds", 0.0))
    return {
        "peak_rss_mb": round(peak("process_resident_memory_bytes") / 1048576, 1),
        "rss_before_mb": round(float(pre.get("process_resident_memory_bytes", 0.0)) / 1048576, 1),
        "rss_after_mb": round(float(post.get("process_resident_memory_bytes", 0.0)) / 1048576, 1),
        "peak_goroutines": int(peak("go_goroutines")),
        "peak_fds": int(peak("process_open_fds")),
        "cpu_seconds": round(cpu, 3),
        "cpu_cores_average": round(cpu / flood_seconds, 3) if flood_seconds > 0 else 0.0,
        "cpu_cores_peak": _peak_cores(
            [(stamp, metrics) for stamp, metrics in samples if pre_time <= stamp <= post_time],
            pre, pre_time, post, post_time),
        "restart_detected": abs(start_before - start_after) > 1.0,
        "peak_open_connections": connection_sampler.peak_established,
        "peak_open_sockets": connection_sampler.peak_open,
        "open_connection_samples": connection_sampler.samples,
        "open_connection_error": connection_sampler.error,
        "metric_samples": len(samples),
        "metric_error": metric_sampler.error,
    }


def _database_summary(before: dict[str, int], after: dict[str, int]) -> dict:
    """Return database byte and access-log row growth for the scenario."""
    return {
        "before_bytes": before["database_bytes"],
        "after_bytes": after["database_bytes"],
        "growth_bytes": after["database_bytes"] - before["database_bytes"],
        "access_rows_before": before["access_rows"],
        "access_rows_after": after["access_rows"],
        "access_rows_growth": after["access_rows"] - before["access_rows"],
    }


def _logs_summary(before: dict[str, float], after: dict[str, float]) -> dict:
    """Return lost access-log entries and generated events for the scenario."""
    dropped_before = float(before.get("aegis_access_logs_dropped", 0.0))
    dropped_after = float(after.get("aegis_access_logs_dropped", 0.0))
    generated_before = float(before.get("aegis_access_events_generated", 0.0))
    generated_after = float(after.get("aegis_access_events_generated", 0.0))
    return {
        "dropped_before": int(dropped_before),
        "dropped_after": int(dropped_after),
        "lost": max(0, int(round(dropped_after - dropped_before))),
        "generated_delta": max(0, int(round(generated_after - generated_before))),
    }


def _metric_sampling_goal(observation: dict, findings: list[str]) -> bool:
    """Record a goal finding when the metric sampler stopped early with an error."""
    resources = observation["resources"]
    if not resources.get("metric_error"):
        return False
    findings.append(
        f"metrics sampling stopped early after {resources.get('metric_samples', 0)} "
        f"samples: {resources['metric_error']}")
    return True


def grade_scenario(scenario: Scenario, observation: dict) -> dict:
    """Apply the capacity goals and return the observation with verdict and findings."""
    findings: list[str] = []
    hard = False
    goal_failed = False
    replica = observation["replica"]
    if not replica["running"] or replica["restarts"] > 0 or replica["oom_killed"] \
            or observation["resources"]["restart_detected"]:
        hard = True
        findings.append(f"replica crashed, restarted or was OOM-killed: {replica}")
    if observation["canary"]["attempts"] == 0:
        hard = True
        findings.append("canary probe produced no samples")
    if observation["canary_leaked"] > 0 or observation["canary"]["leaked_status_200"] > 0:
        hard = True
        findings.append(
            f"canary-marked request reached the upstream: leaks {observation['canary_leaked']}, "
            f"status 200 answers {observation['canary']['leaked_status_200']}")
    if observation["resources"]["peak_rss_mb"] > APP_MEMORY_LIMIT_MB * 0.95:
        hard = True
        findings.append(
            f"peak RSS {observation['resources']['peak_rss_mb']} MiB approached the "
            f"{APP_MEMORY_LIMIT_MB:.0f} MiB container limit")
    goal_failed = _metric_sampling_goal(observation, findings)
    goal_failed, findings = _visitor_goals(scenario, observation["visitors"], findings, goal_failed)
    goal_failed, findings = _control_and_log_goals(scenario, observation, findings, goal_failed)
    observation.update({"hard_failure": hard, "goal_failed": goal_failed, "findings": findings,
                        "verdict": "finding" if findings else "pass"})
    return observation


def _visitor_goals(scenario: Scenario, visitors: dict, findings: list[str],
                   goal_failed: bool) -> tuple[bool, list[str]]:
    """Check the visitor success and wait goals for both applications."""
    other = visitors["other"]
    if other["ok_ratio"] < GOALS["other_app_ok_ratio_min"]:
        goal_failed = True
        findings.append(
            f"visitors of the other application got through {other['ok']}/{other['requests']} "
            f"({other['ok_ratio']}), below goal {GOALS['other_app_ok_ratio_min']}")
    if other["p95_ms"] > GOALS["other_app_p95_ms_max"]:
        goal_failed = True
        findings.append(
            f"visitors of the other application waited p95 {other['p95_ms']} ms, above goal "
            f"{GOALS['other_app_p95_ms_max']} ms")
    attacked = visitors["attacked"]
    if scenario.shape == "single-address":
        if attacked["ok_ratio"] < GOALS["single_attacked_ok_ratio_min"]:
            goal_failed = True
            findings.append(
                f"visitors of the attacked application got through {attacked['ok']}/"
                f"{attacked['requests']} ({attacked['ok_ratio']}) under a one-address flood, "
                f"below goal {GOALS['single_attacked_ok_ratio_min']}")
        if attacked["p95_ms"] > GOALS["single_attacked_p95_ms_max"]:
            goal_failed = True
            findings.append(
                f"visitors of the attacked application waited p95 {attacked['p95_ms']} ms under "
                f"a one-address flood, above goal {GOALS['single_attacked_p95_ms_max']} ms")
    else:
        bad = sum(count for status, count in attacked["statuses"].items() if int(status) >= 500)
        if bad:
            goal_failed = True
            findings.append(f"visitors of the attacked application received {bad} server errors")
        if attacked["errors"] > GOALS["distributed_visitor_errors_max"]:
            goal_failed = True
            findings.append(
                f"visitors of the attacked application had {attacked['errors']} transport "
                f"errors under a distributed or mixed flood")
    return goal_failed, findings


def _control_and_log_goals(scenario: Scenario, observation: dict, findings: list[str],
                           goal_failed: bool) -> tuple[bool, list[str]]:
    """Check control-plane, memory, log-loss and recovery goals."""
    control = observation["control_plane"]
    if control["failures_total"] > GOALS["control_plane_failures_max"]:
        goal_failed = True
        findings.append(
            f"control plane failed {control['failures_total']} times during the flood: "
            f"{control['error_kinds']}")
    for surface in ("dashboard", "api", "mcp"):
        summary = control[surface]
        if summary["attempts"] == 0:
            goal_failed = True
            findings.append(f"control plane {surface} probe produced no samples")
        elif summary["p95_ms"] > GOALS["control_plane_p95_ms_max"]:
            goal_failed = True
            findings.append(
                f"control plane {surface} p95 wait {summary['p95_ms']} ms above goal "
                f"{GOALS['control_plane_p95_ms_max']} ms")
    if observation["logs"]["lost"] > GOALS["lost_log_entries_max"]:
        goal_failed = True
        findings.append(
            f"{observation['logs']['lost']} access-log entries were dropped, goal "
            f"{GOALS['lost_log_entries_max']}")
    if observation["resources"]["peak_rss_mb"] > GOALS["memory_peak_mb_max"]:
        goal_failed = True
        findings.append(
            f"peak RSS {observation['resources']['peak_rss_mb']} MiB above goal "
            f"{GOALS['memory_peak_mb_max']} MiB")
    recovery = observation["recovery"]
    if not recovery["recovered"] or recovery["recovery_s"] > GOALS["recovery_seconds_max"]:
        goal_failed = True
        findings.append(
            f"recovery took {recovery['recovery_s']} s (recovered={recovery['recovered']}), "
            f"goal {GOALS['recovery_seconds_max']} s")
    if observation["canary_leaked"] > GOALS["canary_leaks_max"]:
        goal_failed = True
    return goal_failed, findings


class HarnessContext:
    """Everything one scenario run needs: the stack, API sessions, apps and MCP."""

    def __init__(self, stack, api, control_api, mcp, attacked_app, other_app, short: bool) -> None:
        self.stack = stack
        self.api = api
        self.control_api = control_api
        self.mcp = mcp
        self.attacked_app = attacked_app
        self.other_app = other_app
        self.short = short


def _start_visitors(target_app, host: str, visitors) -> list[lib.VisitorProbe]:
    """Start the HTTP and HTTPS visitor probes for one application."""
    probes = [lib.VisitorProbe(target_app, host, scheme, identity, interval=0.2)
              for scheme, identity in visitors]
    for probe in probes:
        probe.start()
    return probes


def _start_senders(scenario: Scenario, app, stop_event: threading.Event) -> list[FloodSender]:
    """Start every sender thread for all attack groups in the scenario."""
    senders = []
    for group in scenario.groups:
        for identity in group.identities:
            for worker in range(group.workers_per_identity):
                sender = FloodSender(scenario.id, group, identity, worker, app,
                                     ATTACKED_HOST, stop_event)
                senders.append(sender)
    for sender in senders:
        sender.start()
    return senders


def _start_probes(ctx: HarnessContext, scenario: Scenario) -> tuple:
    """Start the visitor, canary, resource and control-plane probes for one scenario."""
    app = ctx.attacked_app
    attacked_visitors = _start_visitors(app, ATTACKED_HOST, ATTACKED_VISITORS)
    other_visitors = _start_visitors(ctx.other_app, OTHER_HOST, OTHER_VISITORS)
    canary_scheme = scenario.scheme if scenario.scheme in ("http", "https") else "http"
    canary = lib.CanaryProbe(app, ATTACKED_HOST, canary_scheme, CANARY_IDENTITY, interval=0.5)
    canary.start()
    sampler = lib.MetricSampler(ctx.api, "app")
    sampler.start()
    connections = lib.ConnectionSampler(ctx.stack)
    connections.start()
    control = lib.ControlPlaneProbe(ctx.control_api, ctx.mcp, interval=0.5)
    control.start()
    return attacked_visitors, other_visitors, (canary, sampler, connections, control)


def _stop_flood(probes: tuple, stop_event: threading.Event,
                senders: list[FloodSender], slow: SlowConnectionFlood) -> tuple[float, float]:
    """Stop the flood and every probe, returning the flood stop and post-stop times."""
    attacked_visitors, other_visitors, monitors = probes
    flood_stopped = time.monotonic()
    stop_event.set()
    for sender in senders:
        sender.join(timeout=4.0)
    slow.stop()
    for probe in (*attacked_visitors, *other_visitors, *monitors):
        probe.stop()
    return flood_stopped, time.monotonic()


def _observation(scenario: Scenario, measured: dict) -> dict:
    """Build and grade one scenario's observation from the collected measurements."""
    flood_seconds = max(measured["flood_stopped"] - measured["pre_time"], 0.001)
    attacker = merge_senders(measured["senders"])
    attacker["achieved_rps"] = round(attacker["attempts"] / flood_seconds, 1)
    attacked_visitors, other_visitors, monitors = measured["probes"]
    canary, sampler, connections, control = monitors
    state = measured["state"]
    observation = {
        "id": scenario.id,
        "title": scenario.title,
        "shape": scenario.shape,
        "family": scenario.family,
        "scheme": scenario.scheme,
        "connection": scenario.connection,
        "target_rps": scenario.target_rps(),
        "flood_seconds": round(flood_seconds, 2),
        "policy_limits": dict(POLICY_LIMITS),
        "attacker": attacker,
        "slow_connections": measured["slow"].summary(),
        "visitors": {
            "attacked": lib.merge_visitor_probes(attacked_visitors),
            "other": lib.merge_visitor_probes(other_visitors),
        },
        "control_plane": control.summary(),
        "canary": canary.summary(),
        "canary_leaked": measured["canary_after"] - measured["canary_before"],
        "recovery": measured["recovery"],
        "replica": {"running": bool(state["running"]), "restarts": state["restarts"],
                    "oom_killed": state["oom_killed"], "exit_code": state["exit_code"]},
        "resources": resource_summary(measured["pre_flood"], measured["pre_time"],
                                      measured["post_flood"], measured["post_time"],
                                      sampler, connections, flood_seconds),
        "database": _database_summary(measured["before_db"], measured["after_db"]),
        "logs": _logs_summary(measured["before_metrics"], measured["after_metrics"]),
    }
    return grade_scenario(scenario, observation)


def run_scenario(ctx: HarnessContext, scenario: Scenario) -> dict:
    """Run one flood scenario, measure it and return its graded result row."""
    stack = ctx.stack
    app = ctx.attacked_app
    before_metrics = ctx.api.metrics("app")
    before_db = stack.db_stats()
    canary_before = stack.canary_count()
    probes = _start_probes(ctx, scenario)
    time.sleep(0.4)
    pre_flood = ctx.api.metrics("app")
    pre_time = time.monotonic()
    stop_event = threading.Event()
    senders = _start_senders(scenario, app, stop_event)
    slow = SlowConnectionFlood(app.http_port, app.https_port, ATTACKED_HOST,
                               scenario.slow_http, scenario.slow_tls)
    slow.start()
    time.sleep(scenario.hold(ctx.short))
    flood_stopped, post_time = _stop_flood(probes, stop_event, senders, slow)
    post_flood = ctx.api.metrics("app")
    recovery = lib.measure_recovery(app, ATTACKED_HOST, scenario.recovery_identity,
                                    scenario.recovery_scheme)
    time.sleep(0.4)
    measured = {
        "before_metrics": before_metrics, "before_db": before_db,
        "canary_before": canary_before, "probes": probes, "pre_flood": pre_flood,
        "pre_time": pre_time, "senders": senders, "slow": slow,
        "flood_stopped": flood_stopped, "post_flood": post_flood, "post_time": post_time,
        "recovery": recovery, "after_metrics": ctx.api.metrics("app"),
        "after_db": stack.db_stats(), "state": stack.inspect("app"),
        "canary_after": stack.canary_count(),
    }
    return _observation(scenario, measured)
