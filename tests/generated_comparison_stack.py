#!/usr/bin/env python3
"""Send one generated-request plan to an Aegis image and record its decisions.

This module stands up one isolated throwaway stack for an image by reusing the
resource-exhaustion fixture, applies the baseline policy to the generated
site, sends every request in the plan through the public gateway and builds a
detection snapshot in the same schema ``tests/compare-detection.py`` uses.
Payloads are only sent to that gateway; nothing is executed and no live target
is contacted. The stack, its volumes and its temporary secrets are removed on
every exit path.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import secrets
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, NamedTuple

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import detection_comparison
import generated_requests
import resource_exhaustion_lib as rx

DEPENDENCIES: list[str] = []

REQUEST_TIMEOUT_SECONDS = 60
ROWS_PAGES_LIMIT = 400
ROWS_WAIT_SECONDS = 120
EVENTS_WAIT_SECONDS = 120
CANARY_WAIT_SECONDS = 120
IMAGE_INSPECT_TIMEOUT_SECONDS = 60


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


class SnapshotContext(NamedTuple):
    """Provenance written into one generated-request snapshot."""

    image: str
    image_id: str
    source_revision: str
    plan_meta: dict[str, Any]


def plan_metadata(seed: int, profile: str, plan: list[dict[str, object]]) -> dict[str, Any]:
    """Return the deterministic identity of one generated plan."""
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {"seed": seed, "profile": profile, "plan_sha256": hashlib.sha256(canonical).hexdigest()}


def _writable_group(group: dict) -> dict:
    """Translate one stored policy group view into its write shape."""
    return {
        "name": group.get("name"), "path_prefix": group.get("path_prefix"),
        "methods": group.get("methods") or [],
        "rule_ids": [rule["rule_id"] for rule in group.get("rules") or []],
    }


def _writable_community(community: dict) -> dict:
    """Translate the stored community mitigations view into its write shape."""
    return {
        "enabled": community.get("enabled"), "mode": community.get("mode"),
        "update_mode": community.get("update_mode"),
        "rule_ids": [rule["rule_id"] for rule in community.get("rules") or []],
    }


def policy_write_spec(spec: dict) -> dict:
    """Translate a stored baseline policy view into the management write shape."""
    writable = {key: value for key, value in spec.items()
                if key not in ("groups", "community_mitigations")}
    writable["groups"] = [_writable_group(group) for group in spec.get("groups") or []]
    community = spec.get("community_mitigations")
    if community is not None:
        writable["community_mitigations"] = _writable_community(community)
    return writable


def _setup_baseline(stack: rx.Stack, api: rx.ManagementAPI, host: str) -> None:
    """Create the site, sign in and bind the built-in baseline policy to it."""
    password = secrets.token_urlsafe(32)
    secret = ""
    try:
        secret = (stack.secret_dir / "bootstrap_secret").read_text(encoding="utf-8").strip()
        api.request("POST", "/api/setup", {"username": "generated-admin",
                                           "password": password, "secret": secret}, expected=201)
        api.login("generated-admin", password)
    finally:
        password = ""
        secret = ""
    site = api.request("POST", "/api/sites", {
        "name": "Generated requests", "hostnames": [host], "upstream": "http://upstream:8000",
        "redirect_https": False, "preserve_host": True, "enabled": True,
    })
    site_id = int(site["id"])
    baseline = next(policy for policy in api.request("GET", "/api/policies") if policy.get("built_in"))
    api.request("PUT", f"/api/policies/{baseline['id']}", {
        "spec": policy_write_spec(baseline["spec"]), "revision": baseline["revision"],
        "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000}],
    })


def _public_request(port: int, entry: dict[str, object], host: str) -> tuple[int, str]:
    """Send one generated request to the public gateway and return status and request id."""
    headers = dict(entry["headers"])
    headers["Host"] = host
    body = str(entry["body"]).encode("utf-8") if entry["body"] else None
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        connection.request(str(entry["method"]), str(entry["path"]), body=body, headers=headers)
        response = connection.getresponse()
        response.read()
        request_id = response.getheader("X-Request-ID") or ""
        return response.status, request_id
    finally:
        connection.close()


def _wait_canary(port: int, host: str) -> None:
    """Wait until the baseline policy refuses the canary request."""
    def probe() -> None:
        status, _ = _public_request(port, {
            "method": "GET", "path": "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "headers": {"User-Agent": generated_requests.USER_AGENT, "Accept": "*/*"}, "body": "",
        }, host)
        assert status in (400, 403, 413), f"baseline canary not refused (HTTP {status})"

    rx.eventually(probe, seconds=CANARY_WAIT_SECONDS)


def _send_plan(stack: rx.Stack, host: str, plan: list[dict[str, object]]) -> list[dict[str, object]]:
    """Send every planned request through the gateway and return its wire record."""
    port = stack.port("app", 8080)
    _wait_canary(port, host)
    sent: list[dict[str, object]] = []
    for entry in plan:
        status, request_id = _public_request(port, entry, host)
        assert request_id, f"generated request {entry['name']} carried no X-Request-ID"
        sent.append({"name": entry["name"], "request_id": request_id, "status": status})
    return sent


def _docker_events(stack: rx.Stack) -> dict[str, dict]:
    """Read the application's structured stdout events keyed by request id."""
    events: dict[str, dict] = {}
    for line in stack.logs("app").splitlines():
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            event = json.loads(text)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("request_id"):
            events[str(event["request_id"])] = event
    return events


def _fetch_rows(api: rx.ManagementAPI, wanted: set[str], since: str) -> dict[str, dict]:
    """Fetch access-log rows for the wanted request ids, newest-first pages."""
    rows: dict[str, dict] = {}
    cursor = ""
    for _ in range(ROWS_PAGES_LIMIT):
        query = f"?limit=200&from={urllib.parse.quote(since, safe='')}"
        if cursor:
            query += "&cursor=" + urllib.parse.quote(cursor, safe="")
        page = api.request("GET", "/api/access-logs" + query)
        for row in page.get("rows") or []:
            request_id = str(row.get("request_id") or "")
            if request_id in wanted:
                rows[request_id] = row
        cursor = str(page.get("next_cursor") or "")
        if not cursor or len(rows) == len(wanted):
            break
    return rows


def _wait_rows(api: rx.ManagementAPI, wanted: set[str], since: str) -> dict[str, dict]:
    """Wait until every sent request has an access-log row."""
    def probe() -> dict[str, dict]:
        found = _fetch_rows(api, wanted, since)
        missing = wanted - set(found)
        assert not missing, f"{len(missing)} generated requests have no access-log row"
        return found

    return rx.eventually(probe, seconds=ROWS_WAIT_SECONDS)


def _wait_events(stack: rx.Stack, wanted: set[str]) -> dict[str, dict]:
    """Wait until every sent request has a structured application event."""
    def probe() -> dict[str, dict]:
        found = _docker_events(stack)
        missing = wanted - set(found)
        assert not missing, f"{len(missing)} generated requests have no application event"
        return found

    return rx.eventually(probe, seconds=EVENTS_WAIT_SECONDS)


def build_snapshot(context: SnapshotContext, sent: list[dict[str, object]],
                   events: dict[str, dict], rows: dict[str, dict]) -> dict:
    """Build one detection snapshot from wire results, events and access rows."""
    records: dict[str, dict] = {}
    for item in sent:
        request_id = str(item["request_id"])
        record = detection_comparison.build_record(events.get(request_id), rows.get(request_id),
                                                   int(item["status"]))
        record["set"] = "generated"
        records[str(item["name"])] = record
    return {
        "schema_version": detection_comparison.SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "image": {"tag": context.image, "id": context.image_id,
                  "source_revision": context.source_revision},
        "data": context.plan_meta,
        "left_out": [],
        "requests": records,
    }


def _image_details(image: str) -> Result:
    """Return the local image id and source revision label for one image."""
    try:
        raw = rx.run_command(["docker", "image", "inspect", image], timeout=IMAGE_INSPECT_TIMEOUT_SECONDS)
        info = json.loads(raw)[0]
    except (RuntimeError, subprocess.SubprocessError, ValueError, IndexError, KeyError) as error:
        return Result(False, None, f"cannot inspect image {image}: {error}")
    revision = (info.get("Config", {}).get("Labels") or {}).get(
        "org.opencontainers.image.revision", "local build")
    return Result(True, {"id": str(info.get("Id", "")), "revision": str(revision)}, None)


def run_image(image: str, seed: int, profile: str) -> Result:
    """Run one generated plan against one image and return its snapshot."""
    plan = generated_requests.generate(seed, profile)
    details = _image_details(image)
    if not details.status:
        return details
    try:
        with rx.open_stack(image) as stack:
            api = rx.ManagementAPI(stack, "app")
            _setup_baseline(stack, api, generated_requests.SITE_HOST)
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
            sent = _send_plan(stack, generated_requests.SITE_HOST, plan)
            wanted = {str(item["request_id"]) for item in sent}
            rows = _wait_rows(api, wanted, since)
            events = _wait_events(stack, wanted)
            context = SnapshotContext(image, str(details.output["id"]),
                                      str(details.output["revision"]),
                                      plan_metadata(seed, profile, plan))
            return Result(True, build_snapshot(context, sent, events, rows), None)
    except (OSError, AssertionError, RuntimeError, KeyError, ValueError) as error:
        return Result(False, None, f"generated run on image {image} failed: {error}")
