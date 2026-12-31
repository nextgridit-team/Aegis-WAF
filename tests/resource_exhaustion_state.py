"""Detection- and state-level attacks for the resource-exhaustion harness.

Detection cases make rule evaluation as expensive as an attacker can: long
inputs that trigger many transforms and regex rules, and deep Base64/URL
decode chains. The engine-cache case creates many distinct compiled policies
against a small engine memory budget and records evictions and recompiles.
State cases drive high-cardinality identities and paths through the rate
limiter, the client-risk table and the field-learning endpoint inventory.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import socket
import time

from resource_exhaustion_cases import Case, CaseContext
from resource_exhaustion_lib import CANARY_MARKER, SITE_HOST, STATE_HOST, ENGINES_HOST

ENGINES_TARGET = "engines"


def _rfc3339_now(minus_seconds: int = 3) -> str:
    """Return a UTC RFC3339 timestamp slightly in the past, for docker logs --since."""
    stamp = datetime.now(timezone.utc).timestamp() - minus_seconds
    return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect_nodelay(port: int):
    """Open a keep-alive HTTP/1.1 connection with Nagle disabled."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.connect()
    if conn.sock is not None:
        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return conn


def _parallel_get(target, host: str, requests_for, total: int, workers: int) -> dict:
    """Send total GETs across workers; requests_for(index) returns (path, headers)."""
    def run_range(bounds):
        start, end = bounds
        conn = _connect_nodelay(target.http_port)
        statuses: dict[int, int] = {}
        errors = 0
        bytes_sent = 0
        try:
            for index in range(start, end):
                path, extra = requests_for(index)
                headers = {"Host": host, "User-Agent": "Aegis-resource-exhaustion/1.0",
                           "Accept": "*/*", **extra}
                head = f"GET {path} HTTP/1.1\r\n" + "".join(
                    f"{name}: {value}\r\n" for name, value in headers.items()) + "\r\n"
                bytes_sent += len(head.encode("utf-8"))
                try:
                    conn.request("GET", path, headers=headers)
                    response = conn.getresponse()
                    response.read()
                    statuses[response.status] = statuses.get(response.status, 0) + 1
                    if response.will_close:
                        conn.close()
                        conn = _connect_nodelay(target.http_port)
                except (OSError, http.client.HTTPException):
                    errors += 1
                    conn.close()
                    conn = _connect_nodelay(target.http_port)
        finally:
            conn.close()
        return statuses, errors, bytes_sent

    step = max(1, total // workers)
    jobs = [(start, min(total, start + step)) for start in range(0, total, step)]
    merged: dict[int, int] = {}
    errors = 0
    bytes_sent = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for statuses, part_errors, part_bytes in pool.map(run_range, jobs):
            for status, count in statuses.items():
                merged[status] = merged.get(status, 0) + count
            errors += part_errors
            bytes_sent += part_bytes
    return {"statuses": merged, "errors": errors, "requests": total, "bytes_sent": bytes_sent}


def _one_request(port: int, method: str, path: str, headers: dict) -> int:
    """Send one request on a fresh connection and return its status."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def _http_probe(target, host: str, path: str, extra: dict) -> int:
    """Send one GET to a target and return the status code."""
    return _one_request(target.http_port, "GET", path,
                        {"Host": host, "User-Agent": "Aegis-resource-exhaustion/1.0",
                         "Accept": "*/*", **extra})


def _regex_backtracking_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send long repetitive inputs through CRS regex, transform and decode rules."""
    count = ctx.count(60, 300)
    payload = "a" * 4000 + "%3Cscript%3Ealert(1)%3C/script%3E"

    def request_for(index: int):
        return (f"/resource-exhaustion/regex?q={payload}&id={case_id}-{index}",
                {"X-Exhaustion-Id": f"{case_id}-{index}", "X-Exhaustion-Canary": CANARY_MARKER})

    result = _parallel_get(ctx.app, SITE_HOST, request_for, count, ctx.count(4, 8))
    blocked = result["statuses"].get(403, 0)
    detail = f"{count} requests of 4 KiB repeated input: statuses {result['statuses']}, errors {result['errors']}"
    return {"limit": "RE2 linear-time regex; facts over 4096 bytes are unknown; body limit 1 MiB",
            "fail_mode": "closed" if blocked == count else "open",
            "detail": detail, "verdict": "pass" if blocked == count and result["errors"] == 0 else "finding",
            "requests": result["requests"], "bytes_sent": result["bytes_sent"],
            "observation": {"statuses": result["statuses"], "errors": result["errors"]}}


def _decode_chain_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send values wrapped in six Base64 layers to exercise bounded decode chains."""
    count = ctx.count(30, 150)
    layer = b"<script>alert(1)</script>"
    for _ in range(6):
        layer = base64.b64encode(layer)
    value = layer.decode()
    query = "&".join(f"p{index}={value}" for index in range(20))

    def request_for(index: int):
        return (f"/resource-exhaustion/decode?{query}&id={case_id}-{index}",
                {"X-Exhaustion-Id": f"{case_id}-{index}"})

    result = _parallel_get(ctx.app, SITE_HOST, request_for, count, 4)
    limited = all(status in (200, 403, 413, 400) for status in result["statuses"])
    detail = (f"{count} requests with 20 six-layer Base64 parameters: statuses {result['statuses']}, "
              f"errors {result['errors']}")
    return {"limit": "decode chain depth 2 (decodeMaxDepth): further printable layers are recorded as unknown, never decoded",
            "fail_mode": "closed" if result["statuses"].get(403, 0) == count else "inspected/unknown",
            "detail": detail, "verdict": "pass" if limited and result["errors"] == 0 else "finding",
            "requests": result["requests"], "bytes_sent": result["bytes_sent"],
            "observation": {"statuses": result["statuses"], "errors": result["errors"]}}


def _group_write(group: dict) -> dict:
    """Translate one stored policy group into the write shape."""
    return {"name": group.get("name"), "path_prefix": group.get("path_prefix"),
            "methods": group.get("methods") or [],
            "rule_ids": [rule["rule_id"] for rule in group.get("rules") or []]}


def _community_write(community: dict) -> dict:
    """Translate stored community mitigations into the write shape."""
    return {"enabled": community.get("enabled"), "mode": community.get("mode"),
            "update_mode": community.get("update_mode"),
            "rule_ids": [rule["rule_id"] for rule in community.get("rules") or []]}


def policy_write_spec(spec: dict) -> dict:
    """Translate the stored policy view into the write shape the API accepts."""
    if not isinstance(spec, dict) or "managed_signatures" not in spec:
        raise ValueError("a stored policy spec carries managed_signatures")
    out = {key: value for key, value in spec.items() if key not in ("groups", "community_mitigations")}
    out["groups"] = [_group_write(group) for group in spec.get("groups") or []]
    community = spec.get("community_mitigations")
    if community is not None:
        out["community_mitigations"] = _community_write(community)
    return out


def _engine_variant(base: dict, index: int) -> dict:
    """Return a policy write spec that compiles to its own engine."""
    paranoia = (index % 4) + 1
    body_limit = (64 << 10, 128 << 10, 256 << 10, 512 << 10)[(index // 4) % 4]
    spec = policy_write_spec(base)
    spec["name"] = f"Exhaustion engine {index}"
    spec["description"] = "Resource-exhaustion engine-cache stress policy"
    managed = dict(spec["managed_signatures"])
    managed["paranoia_level"] = paranoia
    managed["body_limit_bytes"] = body_limit
    spec["managed_signatures"] = managed
    spec.pop("community_mitigations", None)
    spec["groups"] = []
    return spec


def _engine_wait_block(ctx: CaseContext, path: str) -> tuple[int, list[int]]:
    """Wait for the new policy to block (unmarked canary), then record a marked one."""
    seen = []
    status = 0
    for _ in range(80):
        status = _http_probe(ctx.engines, ENGINES_HOST,
                             f"{path}?q=%3Cscript%3Ealert(1)%3C/script%3E", {})
        seen.append(status)
        if status == 403:
            break
        time.sleep(0.25)
    if status != 403:
        return status, seen
    marked = _http_probe(ctx.engines, ENGINES_HOST,
                         f"{path}?q=%3Cscript%3Ealert(1)%3C/script%3E",
                         {"X-Exhaustion-Canary": CANARY_MARKER})
    return marked, seen


def _engine_wait_config(ctx: CaseContext, previous: int) -> int:
    """Wait until the engines replica reports a configuration version past previous."""
    for _ in range(60):
        status = ctx.api.request("GET", "/api/status", service=ENGINES_TARGET)["configuration_version"]
        if status != previous:
            return status
        time.sleep(0.25)
    raise AssertionError("engines replica did not load the new configuration within 15s")


def _engine_churn_attack(ctx: CaseContext, case_id: str) -> dict:
    """Create and activate several distinct engines against a small memory budget."""
    total = ctx.count(4, 10)
    baseline = next(policy for policy in ctx.api.request("GET", "/api/policies") if policy["built_in"])
    statuses = []
    capacities = []
    for index in range(total):
        spec = _engine_variant(baseline["spec"], index)
        version = ctx.api.request("GET", "/api/status", service=ENGINES_TARGET)["configuration_version"]
        policy_id = ctx.api.request("POST", "/api/policies",
                                    {"spec": spec, "revision": 0, "applications": []})["id"]
        version = _engine_wait_config(ctx, version)
        ctx.api.request("PUT", f"/api/policies/{policy_id}",
                        {"spec": spec, "revision": 1,
                         "applications": [{"site_id": ctx.sites["engines"], "source_cidrs": [], "priority": 10000}]})
        version = _engine_wait_config(ctx, version)
        status, _ = _engine_wait_block(ctx, f"/resource-exhaustion/engines?case={case_id}-{index}")
        statuses.append(status)
        capacities.append(ctx.api.request("GET", "/api/policy-capacity", service=ENGINES_TARGET))
        ctx.api.request("PUT", f"/api/policies/{policy_id}",
                        {"spec": spec, "revision": 2, "applications": []})
        _engine_wait_config(ctx, version)
    capacity = capacities[-1]
    detail = (f"{total} distinct engines created on a {capacity['memory_budget'] // 1048576} MiB budget: "
              f"estimated {capacity['estimated_bytes'] // 1048576} MiB, resident {capacity['engines']}, "
              f"evictions {capacity['evictions']}, recompiles {capacity['recompiles']}, "
              f"canary-block statuses {statuses}")
    return {"limit": "MANAGED_ENGINE_MEMORY 128 MiB on this replica (default 4 GiB): LRU eviction, recompile on demand",
            "fail_mode": "closed while compiling (Block answers 503, never skips inspection)",
            "detail": detail, "verdict": "pass" if all(status == 403 for status in statuses) else "finding",
            "observation": {"budget": capacity["memory_budget"], "estimated_bytes": capacity["estimated_bytes"],
                            "engines": capacity["engines"], "evictions": capacity["evictions"],
                            "recompiles": capacity["recompiles"], "compile_statuses": statuses}}


def _rate_limiter_attack(ctx: CaseContext, case_id: str) -> dict:
    """Drive high-cardinality client identities through the flood limiter."""
    count = ctx.count(4000, 100050)
    workers = ctx.count(8, 16)
    since = _rfc3339_now()

    def request_for(index: int):
        return ("/resource-exhaustion/rate?status=ok",
                {"X-Forwarded-For": f"2001:db8::{index >> 16:x}:{index & 0xFFFF:x}"})

    result = _parallel_get(ctx.app, STATE_HOST, request_for, count, workers)
    allowed = result["statuses"].get(200, 0)
    signal = 0
    if not ctx.short:
        signal = _wait_for_log(ctx, "flood_capacity_exceeded", since)
    canary_status = _http_probe(ctx.app, STATE_HOST,
                                "/resource-exhaustion/rate?q=%3Cscript%3Ealert(1)%3C/script%3E",
                                {"X-Forwarded-For": "2001:db8:ffff::1", "X-Exhaustion-Canary": CANARY_MARKER})
    reached_cap = (not ctx.short) and signal > 0
    limit = ("flood limiter bucket cap 100,000: new clients admitted unmetered with the "
             "flood_capacity_exceeded signal" if reached_cap else
             f"flood limiter bucket cap 100,000 (not reached in this run: {count} identities)")
    detail = (f"{count} unique X-Forwarded-For identities: statuses {result['statuses']}, errors {result['errors']}, "
              f"flood_capacity_exceeded events {signal}, canary after flood {canary_status}")
    passed = (result["errors"] == 0 and allowed == count and canary_status == 403
              and (reached_cap or ctx.short))
    return {"limit": limit, "fail_mode": "closed" if canary_status == 403 else "open",
            "detail": detail, "verdict": "pass" if passed else "finding",
            "observation": {"statuses": result["statuses"], "errors": result["errors"],
                            "flood_capacity_exceeded": signal, "canary_after_flood": canary_status}}


def _wait_for_log(ctx: CaseContext, needle: str, since: str) -> int:
    """Wait up to 90s for an access-log signal and return its occurrence count."""
    for _ in range(45):
        count = ctx.stack.count_log_needle("app", needle, since=since)
        if count > 0:
            return count
        time.sleep(2)
    return 0


def _risk_clients_attack(ctx: CaseContext, case_id: str) -> dict:
    """Drive high-cardinality client identities through the risk-scoring table."""
    count = ctx.count(3000, 100050)
    workers = ctx.count(8, 16)
    since = _rfc3339_now()

    def request_for(index: int):
        client = f"2001:db8:1::{(index >> 16) & 0xFFFF:x}:{index & 0xFFFF:x}"
        return ("/resource-exhaustion/risk?q=%3Cscript%3Ealert(1)%3C/script%3E",
                {"X-Forwarded-For": client, "X-Exhaustion-Canary": CANARY_MARKER})

    result = _parallel_get(ctx.app, STATE_HOST, request_for, count, workers)
    blocked = result["statuses"].get(403, 0)
    signal = 0
    if not ctx.short:
        signal = _wait_for_log(ctx, "risk_capacity_exceeded", since)
    listing = ctx.api.request("GET", f"/api/client-risk?site_id={ctx.sites['state']}&limit=1")
    records = len(listing.get("clients") or [])
    reached_cap = (not ctx.short) and signal > 0
    limit = ("client-risk record cap 100,000: further records admitted unscored with the "
             "risk_capacity_exceeded signal" if reached_cap else
             f"client-risk record cap 100,000 (not reached in this run: {count} identities)")
    detail = (f"{count} unique X-Forwarded-For identities with a blocked canary: statuses {result['statuses']}, "
              f"errors {result['errors']}, risk_capacity_exceeded events {signal}, visible records {records}")
    passed = (result["errors"] == 0 and blocked == count and records > 0 and (reached_cap or ctx.short))
    return {"limit": limit, "fail_mode": "closed", "detail": detail,
            "verdict": "pass" if passed else "finding",
            "observation": {"statuses": result["statuses"], "errors": result["errors"],
                            "risk_capacity_exceeded": signal, "records_visible": records}}


def _inventory_request(case_id: str, count: int, queries: tuple[str, str],
                       index: int) -> tuple[str, dict]:
    """Return the path and headers for one field-learning inventory request."""
    first, second = queries
    if index < count:
        return (f"/resource-exhaustion/inventory/item-{index}?{first}",
                {"X-Exhaustion-Id": f"{case_id}-{index}"})
    return (f"/resource-exhaustion/inventory/item-{index - count}?{second}",
            {"X-Exhaustion-Id": f"{case_id}-{index}"})


def _endpoint_inventory_attack(ctx: CaseContext, case_id: str) -> dict:
    """Send many distinct paths and field names to the field-learning inventory."""
    count = ctx.count(400, 800)
    extra = ctx.count(20, 60)
    queries = ("&".join(f"f{index}=v" for index in range(100)),
               "&".join(f"g{index}=v" for index in range(100)))
    result = _parallel_get(ctx.app, STATE_HOST,
                           lambda index: _inventory_request(case_id, count, queries, index),
                           count + extra, ctx.count(4, 8))
    learning = ctx.api.request("GET", f"/api/field-learning?site_id={ctx.sites['state']}")
    endpoints = learning.get("endpoints") or []
    widest = max((len(endpoint.get("fields") or {}) for endpoint in endpoints), default=0)
    allowed = result["statuses"].get(200, 0)
    passed = (result["errors"] == 0 and allowed == count + extra and 0 < len(endpoints) <= 256
              and widest <= 64)
    detail = (f"{count} distinct paths with 100 fields each plus {extra} repeat paths: statuses "
              f"{result['statuses']}, errors {result['errors']}, learned endpoints {len(endpoints)} "
              f"(cap 256), fields on widest endpoint {widest} (cap 64)")
    return {"limit": "field-learning endpoint cap 256/site, field cap 64/endpoint, clients 128/field; path-class cap 256/site",
            "fail_mode": "closed (bounded; further endpoints and fields are dropped)", "detail": detail,
            "verdict": "pass" if passed else "finding",
            "observation": {"statuses": result["statuses"], "errors": result["errors"],
                            "learned_endpoints": len(endpoints), "widest_endpoint_fields": widest}}


def state_cases(ctx: CaseContext) -> list[Case]:
    """Return the detection- and state-level cases for this run."""
    engine_case = Case("detection.engine_cache", "detection", "Many distinct policies / compiled-engine cache",
                       lambda: _engine_churn_attack(ctx, "detection.engine_cache"))
    engine_case.target = "engines"
    engine_case.allow_compile_503 = True
    return [
        Case("detection.regex_backtracking", "detection", "Regex and transform matches on long inputs",
             lambda: _regex_backtracking_attack(ctx, "detection.regex_backtracking")),
        Case("detection.decode_chain", "detection", "Nested Base64 decode chains",
             lambda: _decode_chain_attack(ctx, "detection.decode_chain")),
        engine_case,
        Case("state.rate_limiter_clients", "state", "High-cardinality clients against the rate limiter",
             lambda: _rate_limiter_attack(ctx, "state.rate_limiter_clients")),
        Case("state.risk_clients", "state", "High-cardinality clients against the risk-scoring table",
             lambda: _risk_clients_attack(ctx, "state.risk_clients")),
        Case("state.endpoint_inventory", "state", "High-cardinality paths against the endpoint inventory",
             lambda: _endpoint_inventory_attack(ctx, "state.endpoint_inventory")),
    ]
