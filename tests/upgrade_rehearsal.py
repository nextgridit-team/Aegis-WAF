#!/usr/bin/env python3
"""Rehearse a real-data upgrade from the newest finished v1.0 release.

The release gate's simple upgrade check moves one address object between two
images. This module fills a v1.0 installation through its own API with the
objects an operator configures, upgrades it to the candidate image with the
same data, and checks that every object, request decision and stored record
survives. It also measures the first start, stops a first start in the middle
of its schema migration, checks the old image on the upgraded database, and
restores the pre-upgrade backup by the steps in docs/updating.md.

Called by tests/release-rehearsal.py; its self-test lives in
tests/upgrade_rehearsal_test.py.
"""
from __future__ import annotations

import base64
import contextlib
import dataclasses
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import test_networks

ROOT = Path(__file__).resolve().parents[1]
MISSING = object()
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) UpgradeRehearsal/1.0"
OWNER_USER = "upgrade-admin"
OPERATOR_USER = "upgrade-operator"
REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
TABLE_NAME = re.compile(r"^[a-z0-9_]+$")


@dataclasses.dataclass(frozen=True)
class UpgradeOptions:
    """Images and data volume for one upgrade data rehearsal."""

    candidate: str
    previous: str
    records: int = 100000


@dataclasses.dataclass(frozen=True)
class ProbeRequest:
    """One request in the before/after decision comparison."""

    name: str
    host: str
    path: str
    kind: str
    headers: tuple[tuple[str, str], ...] = ()
    method: str = "GET"
    body: bytes | None = None


@dataclasses.dataclass(frozen=True)
class PublicResponse:
    """Response facts recorded for a public listener request."""

    status: int
    body: str
    headers: tuple[tuple[str, str], ...]
    request_id: str


@dataclasses.dataclass(frozen=True)
class DiffEntry:
    """One leaf difference between two configuration snapshots."""

    path: str
    before: object
    after: object
    before_present: bool
    after_present: bool
    category: str = ""
    reason: str = ""


@dataclasses.dataclass(frozen=True)
class DiffContext:
    """Snapshot facts that identify the documented upgrade mutations."""

    baseline_policy_ids: frozenset[str]
    baseline_policy_names: frozenset[str]


@dataclasses.dataclass
class Dataset:
    """Identifiers and one-time credentials created for this rehearsal."""

    certificates: dict[str, int] = dataclasses.field(default_factory=dict)
    objects: dict[str, int] = dataclasses.field(default_factory=dict)
    groups: dict[str, int] = dataclasses.field(default_factory=dict)
    sites: dict[str, int] = dataclasses.field(default_factory=dict)
    rules: dict[str, int] = dataclasses.field(default_factory=dict)
    policies: list[int] = dataclasses.field(default_factory=list)
    deleted_policy: int = 0
    set_id: str = ""
    idp: int = 0
    channel: int = 0
    alert_rule: int = 0
    admin_id: int = 0
    agent_keys: dict[str, str] = dataclasses.field(default_factory=dict)
    totp_key: str = ""


@dataclasses.dataclass(frozen=True)
class BeforeFacts:
    """Pre-upgrade configuration, counts, decisions and diff context."""

    snapshot: dict[str, object]
    counts: dict[str, int]
    requests: dict[str, dict[str, object]]
    context: DiffContext
    rows: dict[str, int]
    evidence: list[dict[str, object]]


@dataclasses.dataclass(frozen=True)
class AfterFacts:
    """Post-upgrade configuration, counts, evidence and request decisions."""

    snapshot: dict[str, object]
    counts: dict[str, int]
    rows: dict[str, int]
    evidence: list[dict[str, object]]
    requests: dict[str, dict[str, object]]


@dataclasses.dataclass(frozen=True)
class UpgradeCheck:
    """Everything compared after the first start completes."""

    before_snapshot: dict[str, object]
    after_snapshot: dict[str, object]
    before_counts: dict[str, int]
    after_counts: dict[str, int]
    before_rows: dict[str, int]
    after_rows: dict[str, int]
    evidence: list[dict[str, object]]
    evidence_after: list[dict[str, object]]
    diffs: list[DiffEntry]
    changes: list[dict[str, object]]
    failures: list[str]
    interrupt: dict[str, object]


FULL_HEADERS = {
    "hsts": {"enabled": True, "max_age_seconds": 31536000, "include_subdomains": True},
    "forwarded_headers": "standard",
    "request_set": {"X-Probe-Request": "one"},
    "request_remove": ["X-Probe-Remove"],
    "response_set": {"X-Probe-Response": "yes"},
    "response_remove": ["X-Powered-By"],
}

MANAGED_FULL = {
    "mode": "block", "detection_pack": True, "paranoia_level": 2, "inbound_threshold": 10,
    "body_limit_bytes": 131072, "body_limit_action": "process_partial", "response_mode": "observe",
    "response_body_limit_bytes": 131072, "response_body_limit_action": "process_partial",
    "outbound_threshold": 5, "argument_limit": 2000, "decode_inspection": "on",
    "prose_confirmation": "on", "prose_confirmation_decoded": "on",
    "prose_confirmation_structured": "on", "graphql_confirmation": "on",
    "markup_confirmation": "on", "upload_name_confirmation": "on", "image_confirmation": "on",
    "template_confirmation": "on", "odata_confirmation": "on", "domain_confirmation": "on",
    "saml_confirmation": "on", "xml_media_types": "on", "text_media_types": "on",
    "header_inspection": "on", "path_inspection": "on", "xml_inspection": "on",
    "xml_inspection_strict": "off", "allowed_methods": ["GET", "HEAD", "POST", "OPTIONS", "PUT"],
    "allowed_content_types": ["application/json", "application/x-www-form-urlencoded", "text/csv"],
    "stream_window_bytes": 16384, "application_presets": ["wordpress"], "declarations": "on",
    "declaration_content_types": ["rich-text", "sql", "markdown", "code", "shell"],
    "excluded_rule_ids": [920440],
    "scoped_exclusions": [{"rule_ids": [942100], "path_prefix": "/search", "parameters": ["q"],
                           "client_cidrs": ["192.0.2.0/24"]}],
}

DECEPTION_FULL = {
    "traps": [{"method": "GET", "path_pattern": "/probe-trap", "match": "prefix"}],
    "decoy_response": "content",
    "decoy_content": "<!doctype html><html><body>probe decoy</body></html>",
}

DECEPTION_ACTIONS_FULL = {
    "divert_upstream": "https://divert.example.com/landing", "divert_seconds": 60,
    "tarpit_seconds": 5, "tarpit_max_concurrent": 8, "tarpit_max_per_client": 2,
    "decoy_bytes": 2048,
}

CLIENT_RISK_FULL = {
    "mode": "observe",
    "weights": {"managed_rule_hit": 2, "scanner_path": 1, "upstream_4xx": 1,
                "challenge_failure": 8, "rate_denial": 1, "trap_path": 8, "canary_trip": 100},
    "half_life_s": 1800,
    "thresholds": {"log": 10, "challenge": 25, "block": 50, "long_block": 100},
    "block_minutes": 10, "escalation_factor": 2,
}

BOT_CHALLENGE_FULL = {
    "enabled": True, "score_threshold": 90, "clearance_minutes": 30,
    "risk_requests_per_second": 100, "risk_burst": 200, "verified_crawler_mode": "off",
}

ENDPOINT_RATES_FULL = [
    {"path_pattern": "/login", "match": "prefix", "requests_per_second": 3, "burst": 6,
     "scope": "per-client"},
    {"path_pattern": "/api/probe", "match": "exact", "requests_per_second": 10, "burst": 20,
     "scope": "site-wide"},
]

BATTERY: tuple[ProbeRequest, ...] = (
    ProbeRequest("app1-root", "app1.example.com", "/", "ordinary"),
    ProbeRequest("app1-query", "app1.example.com", "/hello?q=probe-value-1", "ordinary"),
    ProbeRequest("app1-trap", "app1.example.com", "/probe-trap", "ordinary"),
    ProbeRequest("app1-search", "app1.example.com", "/search?q=hello%20world", "ordinary"),
    ProbeRequest("app1-header-allow", "app1.example.com", "/", "ordinary",
                 headers=(("X-Probe-Block", "no"),)),
    ProbeRequest("app1-header-block", "app1.example.com", "/", "control",
                 headers=(("X-Probe-Block", "yes"),)),
    ProbeRequest("app2-root", "app2.example.com", "/", "ordinary"),
    ProbeRequest("app2-query", "app2.example.com", "/hello?q=probe-value-1", "ordinary",
                 headers=(("X-Probe-Captured", "probe-header"),)),
    ProbeRequest("app2-observe", "app2.example.com", "/probe-observe", "ordinary"),
    ProbeRequest("app3-gate", "app3.example.com", "/", "ordinary"),
    ProbeRequest("attack-sqli", "app1.example.com",
                 "/search?q=1%27%20OR%20%271%27%3D%271", "attack"),
    ProbeRequest("attack-xss", "app1.example.com",
                 "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "attack"),
    ProbeRequest("attack-traversal", "app1.example.com", "/..%2f..%2fetc%2fpasswd", "attack"),
    ProbeRequest("attack-traversal-query", "app1.example.com",
                 "/download?file=..%2F..%2Fetc%2Fpasswd", "attack"),
    ProbeRequest("attack-command", "app1.example.com",
                 "/run?cmd=cat%20%2Fetc%2Fpasswd", "attack"),
    ProbeRequest("attack-jndi", "app1.example.com",
                 "/log?msg=%24%7Bjndi%3Aldap%3A%2F%2Fexample.com%2Fa%7D", "attack"),
    ProbeRequest("attack-json-sqli", "app1.example.com", "/api/login", "attack",
                 headers=(("Content-Type", "application/json"),), method="POST",
                 body=b'{"username":"admin\' OR \'1\'=\'1"}'),
    ProbeRequest("attack-xml-xxe", "app1.example.com", "/xml", "attack",
                 headers=(("Content-Type", "application/xml"),), method="POST",
                 body=b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'),
)

SNAPSHOT_PATHS: tuple[str, ...] = (
    "/api/administrators", "/api/sites", "/api/policies", "/api/rules",
    "/api/address-objects", "/api/address-groups", "/api/certificates",
    "/api/identity-providers", "/api/application-access", "/api/application-declarations",
    "/api/agent-access", "/api/agent-keys", "/api/alert-rules", "/api/notification-channels",
    "/api/alerts", "/api/alert-deliveries", "/api/saved-searches", "/api/traffic-settings",
    "/api/protection-settings", "/api/signature-sets", "/api/rule-feeds", "/api/config-export",
)

KEY_FIELDS: dict[str, str] = {
    "/api/administrators": "id", "/api/sites": "id", "/api/policies": "id", "/api/rules": "id",
    "/api/address-objects": "id", "/api/address-groups": "id", "/api/certificates": "id",
    "/api/identity-providers": "id", "/api/application-access": "site_id",
    "/api/application-declarations": "site_id", "/api/agent-keys": "id",
    "/api/alert-rules": "id", "/api/notification-channels": "id", "/api/alerts": "id",
    "/api/alert-deliveries": "id", "/api/saved-searches": "id",
    "/api/traffic-settings": "site_id", "/api/protection-settings": "site_id",
    "/api/signature-sets": "id", "/api/rule-feeds": "id",
}

PERSISTED_TABLES: tuple[str, ...] = (
    "access_logs", "traffic_evidence", "alerts", "alert_rules", "notification_channels",
    "administrators", "admin_recovery_codes", "agent_keys", "identity_providers",
    "application_access", "application_declarations", "sites", "site_hosts", "certificates",
    "policies", "policy_assignments", "policy_revisions", "rules", "rule_revisions",
    "address_objects", "address_groups", "saved_searches", "traffic_settings",
    "protection_settings", "proxy_headers", "signature_sets", "rule_feeds", "rule_catalog",
    "audit_events", "mcp_simulations",
)

APP_OVERRIDE = {"app": {"restart": "no", "extra_hosts": ["api.github.com:127.0.0.1"]}}


class ManagementClient:
    """Management API session with its own cookie jar and CSRF token."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def _call(self, method: str, path: str, body: object, expected: tuple[int, ...]) -> Any:
        request = urllib.request.Request(
            self.base + path, data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf",
                     "X-CSRF-Token": self.csrf})
        status, raw = self._open(request)
        if status not in expected:
            raise RuntimeError(f"{method} {path}: HTTP {status}, wanted {expected}: {raw[:300]!r}")
        return json.loads(raw or b"null")

    def _open(self, request: urllib.request.Request) -> tuple[int, bytes]:
        try:
            with self.opener.open(request, timeout=60) as response:
                return response.getcode(), response.read()
        except urllib.error.HTTPError as error:
            return error.getcode(), error.read()

    def get(self, path: str) -> Any:
        """Read one management resource."""
        return self._call("GET", path, None, (200,))

    def post(self, path: str, body: object) -> Any:
        """Create one management resource."""
        return self._call("POST", path, body, (200, 201, 202))

    def put(self, path: str, body: object) -> Any:
        """Replace one management resource."""
        return self._call("PUT", path, body, (200, 201))

    def delete(self, path: str, body: object) -> Any:
        """Delete one management resource."""
        return self._call("DELETE", path, body, (200,))

    def login(self, username: str, value: str) -> dict[str, Any]:
        """Sign in without a second factor and keep the session CSRF token."""
        data = self.post("/api/login", {"username": username, "password": value})
        if not isinstance(data, dict) or data.get("mfa_required"):
            raise RuntimeError("unexpected sign-in response")
        self.csrf = str(data["csrf"])
        return data

    def login_with_mfa(self, username: str, value: str, totp_key: str) -> dict[str, Any]:
        """Sign in with password and a current six-digit second-factor code."""
        first = self.post("/api/login", {"username": username, "password": value})
        if not isinstance(first, dict) or not first.get("mfa_required"):
            raise RuntimeError("sign-in did not ask for the second factor")
        second = self.post("/api/login/mfa",
                           {"ticket": first["ticket"], "code": _totp_code(totp_key)})
        if not isinstance(second, dict):
            raise RuntimeError("unexpected second-factor response")
        self.csrf = str(second["csrf"])
        return second


def _totp_code(totp_key: str, offset: int = 0) -> str:
    """Return the six-digit TOTP code for the current or offset 30-second step."""
    padded = totp_key.upper() + "=" * ((8 - len(totp_key) % 8) % 8)
    key = base64.b32decode(padded)
    step = int(time.time() // 30) + offset
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    position = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[position:position + 4])[0] & 0x7FFFFFFF
    return f"{number % 1000000:06d}"


def _public_request(port: int, request: ProbeRequest) -> PublicResponse:
    """Send one request to the loopback-published public listener."""
    headers = {"Host": request.host, "User-Agent": USER_AGENT}
    headers.update(dict(request.headers))
    with contextlib.closing(http.client.HTTPConnection(
            "127.0.0.1", port, timeout=10)) as connection:
        connection.request(request.method, request.path, body=request.body, headers=headers)
        response = connection.getresponse()
        body = response.read(512).decode(errors="replace")
        response_headers = tuple(response.getheaders())
        lowered = {name.lower(): value for name, value in response_headers}
        return PublicResponse(response.status, body, response_headers,
                              lowered.get("x-request-id", ""))


def _public_status(port: int, host: str) -> int:
    """Return the public listener status, or 0 when no answer arrived."""
    try:
        return _public_request(port, ProbeRequest("probe", host, "/", "ordinary")).status
    except (OSError, http.client.HTTPException, TimeoutError):
        return 0


def _ready_status(base: str) -> int:
    """Return the management readiness status, or 0 when unreachable."""
    transport = urllib.request.Request(base + "/readyz")
    try:
        with urllib.request.urlopen(transport, timeout=5) as response:
            return response.getcode()
    except urllib.error.HTTPError as error:
        return error.getcode()
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return 0


def _flatten(value: object, prefix: str) -> dict[str, object]:
    """Flatten JSON-like data to slash paths, keeping empty containers visible."""
    flat: dict[str, object] = {}
    stack: list[tuple[str, object]] = [(prefix, value)]
    while stack:
        path, current = stack.pop()
        if isinstance(current, dict):
            if not current:
                flat[path] = {}
            for key, item in current.items():
                stack.append((f"{path}/{key}", item))
        elif isinstance(current, list):
            if not current:
                flat[path] = []
            for index, item in enumerate(current):
                stack.append((f"{path}[{index}]", item))
        else:
            flat[path] = current
    return flat


def _key_items_by_field(body: object, field: str, label: str) -> object:
    """Key a list by one field of each item so ordering changes cannot hide edits."""
    if not isinstance(body, list):
        return body
    keyed: dict[str, object] = {}
    for item in body:
        if not isinstance(item, dict) or field not in item:
            raise RuntimeError(f"{label} item lacks {field}")
        keyed[str(item[field])] = item
    return keyed


def _keyed_items(endpoint: str, body: object) -> object:
    """Key a list response by its natural id so ordering changes cannot hide edits."""
    field = KEY_FIELDS.get(endpoint)
    if field is None:
        return body
    return _key_items_by_field(body, field, endpoint)


def _normalize_policy_item(policy: object) -> None:
    """Drop revision history and expose the policy name for keyed comparison."""
    if not isinstance(policy, dict):
        return
    policy.pop("revisions", None)
    policy.pop("revision", None)
    spec = policy.get("spec")
    policy["name"] = spec.get("name", "") if isinstance(spec, dict) else ""


def _key_named_items(items: object) -> object:
    """Key a config-export list section by item name, leaving other shapes alone."""
    if not isinstance(items, list):
        return items
    keyed: dict[str, object] = {}
    for item in items:
        if isinstance(item, dict):
            keyed[str(item.get("name", item.get("id", "")))] = item
    return keyed


def _config_export_normalized(body: object) -> object:
    """Drop generated history from the bundle and key its objects by identity."""
    if not isinstance(body, dict):
        raise RuntimeError("configuration export is not an object")
    data = json.loads(json.dumps(body))
    data.pop("generated_at", None)
    policies = data.get("policies")
    if isinstance(policies, list):
        for policy in policies:
            _normalize_policy_item(policy)
    for section in ("address_objects", "address_groups", "rules"):
        data[section] = _key_items_by_field(data.get(section), "id", f"/{section}")
    data["alert_rules"] = _key_named_items(data.get("alert_rules"))
    for section in ("certificates", "sites", "policies", "rule_feeds"):
        data[section] = _key_named_items(data.get(section))
    return data


def _normalized_snapshot(snapshot: dict[str, object]) -> dict[str, object]:
    """Flatten every snapshot endpoint under stable natural keys."""
    flat: dict[str, object] = {}
    for endpoint, body in snapshot.items():
        if endpoint == "/api/config-export":
            normalized = _config_export_normalized(body)
        else:
            normalized = _keyed_items(endpoint, body)
        flat.update(_flatten(normalized, endpoint))
    return flat


def _snapshot_diff(before: dict[str, object], after: dict[str, object]) -> list[DiffEntry]:
    """Return every leaf difference between two flattened snapshots."""
    entries: list[DiffEntry] = []
    for path in sorted(set(before) | set(after)):
        old = before.get(path, MISSING)
        new = after.get(path, MISSING)
        if old is MISSING and new is MISSING:
            continue
        if old is not MISSING and new is not MISSING and old == new:
            continue
        entries.append(DiffEntry(
            path, None if old is MISSING else old, None if new is MISSING else new,
            old is not MISSING, new is not MISSING))
    return entries


def _baseline_identities(before: dict[str, object]) -> tuple[set[str], set[str]]:
    """Collect ids and names of the built-in policies before the upgrade."""
    policy_ids: set[str] = set()
    policy_names: set[str] = set()
    policies = before.get("/api/policies")
    if isinstance(policies, list):
        for policy in policies:
            if isinstance(policy, dict) and (policy.get("built_in") or policy.get("built_in_key")):
                policy_ids.add(str(policy.get("id")))
                spec = policy.get("spec")
                if isinstance(spec, dict):
                    policy_names.add(str(spec.get("name", "")))
    return policy_ids, policy_names


def _diff_context(before: dict[str, object]) -> DiffContext:
    """Collect the baseline policy identities and names."""
    policy_ids, policy_names = _baseline_identities(before)
    return DiffContext(frozenset(policy_ids), frozenset(policy_names))


def _is_runtime_path(path: str) -> bool:
    """True for feed-sync runtime fields that are not stored configuration."""
    suffixes = ("/last_attempt", "/last_success", "/next_sync", "/error", "/catalogue_revision",
                "/catalogue_published_at")
    return path.startswith("/api/rule-feeds/") and path.endswith(suffixes)


def _is_added_only(entry: DiffEntry) -> bool:
    """True when a field is new on the candidate read view."""
    return not entry.before_present and entry.after_present


def _read_view_site(entry: DiffEntry) -> str:
    """Reason when a site read-view field is newly present."""
    path = entry.path
    if not _is_added_only(entry) or not path.startswith("/api/sites/"):
        return ""
    if path.endswith("/technologies"):
        return "read view adds schema59 site technologies (empty list)"
    if "/protection_status/" in path and "/websocket/" in path:
        return "read view adds protection_status websocket fields"
    return ""


def _read_view_policy(entry: DiffEntry) -> str:
    """Reason when a rule or policy read-view actor field is newly present."""
    path = entry.path
    if not _is_added_only(entry):
        return ""
    if not (path.startswith("/api/policies/") or path.startswith("/api/rules/")):
        return ""
    if path.endswith("/created_by") or path.endswith("/updated_by"):
        return "management-api 14/17 adds rule and policy actor fields"
    return ""


def _read_view_access(entry: DiffEntry) -> str:
    """Reason when a certificate, access or alert read-view field appears."""
    path = entry.path
    if not _is_added_only(entry):
        return ""
    if path.startswith("/api/certificates/") and path.endswith("/renewal_source"):
        return "management-api overview adds certificate renewal_source"
    if path.startswith("/api/application-access/") and (
            "/settings/identity_headers/" in path or "/settings/identity_token/" in path):
        return "management-api 19 adds identity_headers and identity_token blocks"
    if path.startswith("/api/alerts/") and path.endswith("/cleared_at"):
        return "management-api 13 adds alert cleared_at"
    return ""


def _read_view_other(entry: DiffEntry) -> str:
    """Reason when another documented read-view field is newly present."""
    path = entry.path
    if not _is_added_only(entry):
        return ""
    if path.startswith("/api/protection-settings/"):
        return "management-api 29 lists every application with name and default"
    if path.startswith("/api/rule-feeds/") and path.endswith("/notice"):
        return "schema75 adds the rule feed notice column (empty default)"
    if path.startswith("/api/config-export/sites/") and path.endswith("/access_exceptions"):
        return "bundle format v3 adds access_exceptions (empty default)"
    if path.startswith("/api/application-access/") and path.endswith("/settings/exceptions"):
        return "management-api 19 adds application access exceptions (empty default)"
    return ""


def _read_view_change(entry: DiffEntry) -> tuple[str, str]:
    """Classify documented read-view field additions on the candidate."""
    finders = (_read_view_site, _read_view_policy, _read_view_access, _read_view_other)
    for finder in finders:
        reason = finder(entry)
        if reason:
            return "documented", reason
    return "", ""


def _policy_migration(entry: DiffEntry, context: DiffContext) -> str:
    """Reason when a baseline policy takes its documented upgrade revision."""
    path = entry.path
    parts = path.split("/")
    if len(parts) < 4 or parts[3] not in context.baseline_policy_ids:
        return ""
    if path.endswith("/revision") and entry.before_present and entry.after_present:
        return "schema65 following-policy migration records revision 2"
    if path.endswith("/spec/community_mitigations/selection"):
        if not entry.before_present and entry.after == "all":
            return "schema65 following policy keeps all available rules"
    return ""


def _feed_migration(entry: DiffEntry) -> str:
    """Reason when the community feed source moves to the schema-5 channel."""
    path = entry.path
    if not path.endswith("/url"):
        return ""
    if not ("/api/rule-feeds/" in path or "/api/config-export/rule_feeds/" in path):
        return ""
    if str(entry.before).endswith("/release.json") and str(entry.after).endswith(
            "/release-v5.json"):
        return "community feed source upgrades to the schema-5 channel"
    return ""


def _export_policy_selection(entry: DiffEntry, context: DiffContext) -> str:
    """Reason when a baseline policy's exported selection becomes all available."""
    path = entry.path
    prefix = "/api/config-export/policies/"
    if not path.startswith(prefix) or not path.endswith(
            "/spec/community_mitigations/selection"):
        return ""
    parts = path.split("/")
    if len(parts) > 4 and parts[4] in context.baseline_policy_names:
        if entry.after == "all":
            return "schema65 following policy keeps all available rules"
    return ""


def _export_migration(entry: DiffEntry, context: DiffContext) -> str:
    """Reason when a configuration bundle header or baseline policy changes."""
    path = entry.path
    if path == "/api/config-export/bundle_version" and (entry.before, entry.after) == (2, 3):
        return "configuration bundle format advances to version 3"
    if path == "/api/config-export/schema_version" and isinstance(entry.before, int):
        if isinstance(entry.after, int) and entry.before < entry.after:
            return "database schema migrations apply"
    return _export_policy_selection(entry, context)


def _migration_change(entry: DiffEntry, context: DiffContext) -> tuple[str, str]:
    """Classify documented upgrade mutations of stored configuration."""
    if entry.path.startswith("/api/policies/"):
        reason = _policy_migration(entry, context)
        if reason:
            return "documented", reason
    reason = _feed_migration(entry)
    if reason:
        return "documented", reason
    if entry.path.startswith("/api/config-export/"):
        reason = _export_migration(entry, context)
        if reason:
            return "documented", reason
    return "", ""


def _classify_diff(entry: DiffEntry, context: DiffContext) -> DiffEntry:
    """Attach the documented/runtime/unexpected category to one difference."""
    if _is_runtime_path(entry.path):
        return dataclasses.replace(entry, category="runtime", reason="feed sync runtime state")
    read_reason = _read_view_change(entry)
    if read_reason[0]:
        return dataclasses.replace(entry, category=read_reason[0], reason=read_reason[1])
    moved = _migration_change(entry, context)
    if moved[0]:
        return dataclasses.replace(entry, category=moved[0], reason=moved[1])
    return dataclasses.replace(entry, category="unexpected", reason="unexplained object change")


def _public_payload(port: int, request: ProbeRequest) -> PublicResponse:
    """Send a public battery request and return the response."""
    return _public_request(port, request)


def _decision_row(row: dict[str, object]) -> dict[str, object]:
    """Extract the decision fields compared across upgrades."""
    managed = row.get("managed_signatures")
    rule_ids: set[str] = set()
    if isinstance(managed, dict):
        rule_ids.update(str(item) for item in (managed.get("rule_ids") or []))
    for result in row.get("rule_results") or []:
        if isinstance(result, dict) and result.get("rule_id") is not None:
            rule_ids.add(str(result["rule_id"]))
    signals = row.get("signals") or []
    return {"status": row.get("status"), "blocked": bool(row.get("blocked")),
            "signals": sorted(str(item) for item in signals),
            "rule_ids": sorted(rule_ids)}


def _wait_decision(client: ManagementClient, request_id: str) -> dict[str, object]:
    """Wait for the recorded access row of one battery request."""
    if not REQUEST_ID.match(request_id):
        raise RuntimeError("battery response lacked a usable request id")
    query = urllib.parse.urlencode({"request_id": request_id, "limit": 1})
    for _ in range(80):
        data = client.get(f"/api/access-logs?{query}")
        rows = data.get("rows") if isinstance(data, dict) else None
        if isinstance(rows, list) and rows:
            return _decision_row(rows[0])
        time.sleep(0.25)
    raise RuntimeError(f"no access row recorded for request {request_id}")


class UpgradeDataStep:
    """Run the real-data upgrade rehearsal as one release-rehearsal step."""

    def __init__(self, harness: object, options: UpgradeOptions) -> None:
        self.harness = harness
        self.options = options
        self.dataset = Dataset()
        self.owner_value = secrets.token_urlsafe(24)
        self.operator_value = secrets.token_urlsafe(24)
        self.records: dict[str, object] = {}

    def run(self) -> None:
        """Execute every upgrade data stage and record its evidence."""
        if "@sha256:" not in self.options.previous:
            raise RuntimeError("--previous must name a digest-pinned v1.0 release")
        if "@sha256:" not in self.options.candidate:
            raise RuntimeError("--image must name a digest-pinned candidate")
        if self.options.records < 1:
            raise RuntimeError("--upgrade-records must be positive")
        project = self.harness.project("upgrade-data")
        secret_dir = self.harness.secrets_dir("upgrade-data")
        self.harness.ensure_image(self.options.previous)
        self.harness.ensure_image(self.options.candidate)
        os.environ.update({"HTTP_PUBLISH": "127.0.0.1:0", "HTTPS_PUBLISH": "127.0.0.1:0",
                           "MANAGEMENT_PUBLISH": "127.0.0.1:0"})
        previous = self._overlay(self.options.previous, secret_dir, project)
        candidate = self._overlay(self.options.candidate, secret_dir, project)
        self.harness.compose(project, previous, "config", "--quiet")
        self._bring_up(project, previous)
        client = self._client(project, previous)
        bootstrap_value = (secret_dir / "bootstrap_secret").read_text().strip()
        client.post("/api/setup", {"username": OWNER_USER, "password": self.owner_value,
                                   "secret": bootstrap_value})
        client.login(OWNER_USER, self.owner_value)
        client = self._fill(client, project, previous)
        web = self._web_port(project, previous)
        self._wait_effective(web, client)
        self._generate_traffic(project, previous, web, client)
        before = self._capture_before(project, previous, web, client)
        dump = self.harness.temp / "aegis-waf.dump"
        self._pg_dump(project, previous, dump)
        interrupt = self._interrupt_and_measure(project, candidate)
        mgmt_after, web_after = self._ports(project, candidate)
        client_after = ManagementClient(mgmt_after)
        client_after.login(OWNER_USER, self.owner_value)
        after = self._capture_after(project, candidate, web_after, client_after, before)
        self._check_deleted_migrated_policy(project, candidate)
        diffs = [_classify_diff(item, before.context) for item in _snapshot_diff(
            _normalized_snapshot(before.snapshot), _normalized_snapshot(after.snapshot))]
        changes, failures = _compare_requests(before.requests, after.requests)
        check = UpgradeCheck(before.snapshot, after.snapshot, before.counts, after.counts,
                             before.rows, after.rows, before.evidence, after.evidence,
                             diffs, changes, failures, interrupt)
        self._check_upgrade(check)
        wayback = self._old_image_attempt(project, previous)
        restore = self._restore_backup(project, previous, dump, before)
        self._publish(check, wayback, restore)
        UpdateProtectionStep(self.harness, self.options.previous, self.options.candidate).execute()

    def _capture_before(self, project: str, overlay: Path, web: int,
                        client: ManagementClient) -> BeforeFacts:
        """Capture pre-upgrade objects, counts, evidence samples and decisions."""
        requests = self._battery(web, client)
        snapshot = self._snapshot(client)
        counts = self._table_counts(project, overlay)
        rows = self._access_preservation(project, overlay)
        evidence = self._evidence_sample(client, project, overlay)
        return BeforeFacts(snapshot, counts, requests, _diff_context(snapshot), rows, evidence)

    def _capture_after(self, project: str, overlay: Path, web: int,
                       client: ManagementClient, before: BeforeFacts) -> AfterFacts:
        """Capture post-upgrade objects, counts, evidence samples and decisions."""
        snapshot = self._snapshot(client)
        counts = self._table_counts(project, overlay)
        rows = self._access_preservation(project, overlay)
        highest = int(before.rows["max_id"])
        rows["preserved_count"] = int(self._psql(
            project, overlay, f"SELECT count(*) FROM access_logs WHERE id <= {highest}"))
        evidence = self._evidence_after(client, before.evidence)
        requests = self._battery(web, client)
        return AfterFacts(snapshot, counts, rows, evidence, requests)

    def _publish(self, check: UpgradeCheck, wayback: dict[str, object],
                 restore: dict[str, object]) -> None:
        """Store the concise evidence report for the release rehearsal record."""
        diffs = check.diffs
        report = {
            "options": dataclasses.asdict(self.options), "schema": check.interrupt["schema"],
            "dataset": self._dataset_summary(), "interrupt": check.interrupt,
            "first_start": check.interrupt["clean_start"],
            "differences": [dataclasses.asdict(item) for item in diffs
                            if item.category != "runtime"],
            "runtime_differences": sum(1 for item in diffs if item.category == "runtime"),
            "request_decisions": {"changed": check.changes, "failures": check.failures},
            "evidence": {"before_rows": check.evidence, "after_rows": check.evidence_after},
            "wayback": wayback, "restore": restore,
        }
        self.records["upgrade_data"] = report
        self.harness.records["upgrade_data"] = report

    def _require(self, name: str, condition: object, failure: str) -> None:
        """Record a check, showing detail only when it fails."""
        ok = bool(condition)
        self.harness.require(name, ok, "" if ok else failure)

    def _overlay(self, image: str, secret_dir: Path, project: str) -> Path:
        """Create an overlay for one image with no auto-restart and no feed egress."""
        return self.harness.overlay_for(image, secret_dir, extra=APP_OVERRIDE, project=project)

    def _bring_up(self, project: str, overlay: Path) -> None:
        """Start the database, fixture origin and application containers."""
        self.harness.compose(project, overlay, "up", "--no-build", "--wait",
                             "--wait-timeout", "180", "db", "upstream", "app")

    def _client(self, project: str, overlay: Path) -> ManagementClient:
        """Return a management client for the current stack."""
        mgmt, _ = self._ports(project, overlay)
        return ManagementClient(mgmt)

    def _ports(self, project: str, overlay: Path) -> tuple[str, int]:
        """Return the loopback management base and public port."""
        mgmt = f"http://127.0.0.1:{self.harness.port(project, overlay, 'app', 9090)}"
        web = self.harness.port(project, overlay, "app", 8080)
        return mgmt, web

    def _web_port(self, project: str, overlay: Path) -> int:
        """Return the current public listener port."""
        _, web = self._ports(project, overlay)
        return web

    def _fill(self, client: ManagementClient, project: str, overlay: Path) -> ManagementClient:
        """Fill the v1.0 installation through its own management API."""
        self._fill_certificates(client)
        self._fill_addresses(client)
        self._fill_sites(client)
        self._fill_traffic_settings(client)
        self._fill_declarations(client)
        self._fill_rules(client)
        self._fill_policies(client)
        self._fill_administrators(client)
        self._fill_integrations(client)
        self._fill_alerts(client)
        self._fill_searches(client)
        return self._fill_deleted_migrated_policy(project, overlay, client)

    def _fill_deleted_migrated_policy(self, project: str, overlay: Path,
                                      client: ManagementClient) -> ManagementClient:
        """Leave a migration audit row for a policy the operator deleted.

        A v1.0 installation that upgraded from an earlier 1.0 build has
        policy.feed_follow_migrated rows naming policies its startup migration
        adopted. An operator can delete such a policy afterwards; the audit row
        stays, so the candidate starts with a row naming a missing policy.
        """
        created = int(client.post("/api/policies", {
            "spec": {"name": "Upgrade deleted migrated policy", "description": "Deleted after migration",
                     "mode": "observe", "flood_enabled": False, "bot_enabled": False,
                     "block_empty_user_agent": False, "requests_per_second": 20, "burst": 60,
                     "site_requests_per_second": 1000, "site_burst": 2000,
                     "community_mitigations": {"enabled": True, "mode": "inherit",
                                               "update_mode": "pinned", "rule_ids": [3]},
                     "groups": []},
            "applications": []})["id"])
        self.dataset.deleted_policy = created
        self._psql(project, overlay,
                   "UPDATE policies SET spec = spec #- '{community_mitigations,update_mode}' "
                   f"WHERE id = {created}")
        self.harness.compose(project, overlay, "up", "-d", "--no-build", "--no-deps",
                             "--force-recreate", "app")
        mgmt, _ = self._ports(project, overlay)
        for _ in range(300):
            if _ready_status(mgmt) == 200:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("the earlier image did not restart after the legacy policy was stored")
        client = ManagementClient(mgmt)
        client.login(OWNER_USER, self.owner_value)
        migrated = int(self._psql(
            project, overlay,
            "SELECT count(*) FROM audit_events WHERE action = 'policy.feed_follow_migrated' "
            f"AND resource = '{created}'"))
        if migrated != 1:
            raise RuntimeError(f"the earlier image did not audit the legacy policy: rows={migrated}")
        revision = int(client.get(f"/api/policies/{created}")["revision"])
        client.delete(f"/api/policies/{created}", {"revision": revision})
        return client

    def _check_deleted_migrated_policy(self, project: str, overlay: Path) -> None:
        """Require the candidate to start with the deleted policy's audit row and no marker."""
        ident = int(self.dataset.deleted_policy)
        if ident <= 0:
            raise RuntimeError("the upgrade rehearsal created no deleted migrated policy")
        present = self._psql(project, overlay, f"SELECT count(*) FROM policies WHERE id = {ident}")
        markers = self._psql(project, overlay,
                             f"SELECT count(*) FROM policy_notice_decisions WHERE policy_id = {ident}")
        audits = self._psql(
            project, overlay,
            "SELECT count(*) FROM audit_events WHERE action = 'policy.feed_follow_migrated' "
            f"AND resource = '{ident}'")
        self._require(
            "upgrade data: a deleted migrated policy does not stop the upgrade",
            present == "0" and markers == "0" and int(audits) >= 1,
            f"deleted policy={ident} rows={present} markers={markers} audit_rows={audits}")

    def _fill_certificates(self, client: ManagementClient) -> None:
        directory = self.harness.temp / "upgrade-certs"
        directory.mkdir(exist_ok=True)
        for name, hosts in (("wild", ["app1.example.com", "app2.example.com"]),
                            ("app3", ["app3.example.com"])):
            chain = directory / f"{name}.pem"
            key = directory / f"{name}.key"
            command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                       "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out",
                       str(chain), "-days", "2", "-subj", f"/CN={hosts[0]}",
                       "-addext", "subjectAltName=" + ",".join(f"DNS:{host}" for host in hosts),
                       "-addext", "basicConstraints=critical,CA:FALSE"]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
            if result.returncode:
                raise RuntimeError(f"certificate creation failed: {result.stderr[:200]}")
            created = client.post("/api/certificates", {
                "name": f"Upgrade {name}", "chain_pem": chain.read_text(),
                "private_key_pem": key.read_text()})
            self.dataset.certificates[name] = int(created["id"])

    def _fill_addresses(self, client: ManagementClient) -> None:
        for name, value, local in (("office", "192.0.2.0/24", False),
                                   ("partner", "198.51.100.10", True),
                                   ("blocked", "203.0.113.0/24", False)):
            body = {"name": f"Upgrade {name}", "description": "synthetic documentation range",
                    "value": value}
            if local:
                body["is_local"] = True
            self.dataset.objects[name] = int(client.post("/api/address-objects", body)["id"])
        for name, members in (("allowed", ["office", "partner"]), ("blocked", ["blocked"])):
            created = client.post("/api/address-groups", {
                "name": f"Upgrade {name} group", "description": "synthetic group",
                "object_ids": [self.dataset.objects[item] for item in members]})
            self.dataset.groups[name] = int(created["id"])

    def _site_protection(self) -> dict[str, object]:
        """Build full local protection settings for the first application."""
        obj = self.dataset.objects
        return {
            "bot_challenge": {"enabled": False, "score_threshold": 55, "clearance_minutes": 30,
                              "risk_requests_per_second": 30, "risk_burst": 60,
                              "verified_crawler_mode": "off"},
            "trusted_addresses": {"object_ids": [obj["office"]], "group_ids": []},
            "flood_exempt_addresses": {"object_ids": [obj["partner"]], "group_ids": []},
            "bot_exempt_addresses": {"object_ids": [], "group_ids": [self.dataset.groups["allowed"]]},
            "mode": "block", "requests_per_second": 1000, "burst": 2000,
            "site_requests_per_second": 5000, "site_burst": 10000, "bot_mode": "off",
            "block_empty_user_agent": False, "client_fingerprinting": False,
            "client_risk": CLIENT_RISK_FULL, "field_learning": {"mode": "observe"},
            "trusted_proxies": ["192.0.2.10"], "client_ip_header": "x-forwarded-for",
            "flood_exempt_cidrs": ["198.51.100.0/24"], "bot_exempt_cidrs": ["192.0.2.0/24"],
        }

    def _fill_sites(self, client: ManagementClient) -> None:
        base = {"upstream": "http://upstream:8000", "redirect_https": False,
                "preserve_host": True, "enabled": True, "initial_policy_id": 0}
        first = dict(base, name="Upgrade App One", hostnames=["app1.example.com"],
                     certificate_id=self.dataset.certificates["wild"], traffic_profile="web",
                     stream_window_bytes=8192, block_title="Upgrade blocked",
                     block_contact="security@example.com", block_reference="UPGRADE-1321",
                     headers=FULL_HEADERS, protection=self._site_protection())
        second = dict(base, name="Upgrade App Two", hostnames=["app2.example.com"],
                      certificate_id=self.dataset.certificates["wild"])
        third = dict(base, name="Upgrade App Three", hostnames=["app3.example.com"],
                     certificate_id=self.dataset.certificates["app3"])
        for key, payload in (("one", first), ("two", second), ("three", third)):
            self.dataset.sites[key] = int(client.post("/api/sites", payload)["id"])

    def _fill_traffic_settings(self, client: ManagementClient) -> None:
        sample_every = max(1, self.options.records // 300)
        client.put(f"/api/traffic-settings/{self.dataset.sites['two']}", {
            "security_events_disabled": False, "security_samples": True,
            "redact_patterns": ["upgrade-secret-[0-9]+"], "enabled": True, "capture_path": True,
            "query_keys": ["q"], "header_keys": ["X-Probe-Captured"],
            "json_body_keys": ["/email"], "sample_every": sample_every,
            "max_per_minute": 600, "retention_hours": 24})

    def _fill_declarations(self, client: ManagementClient) -> None:
        client.put(f"/api/application-declarations/{self.dataset.sites['one']}", {
            "revision": 0, "declarations": [
                {"path_prefix": "/kb/articles", "location": "form", "field_name": "body",
                 "content_type": "rich-text"},
                {"path_prefix": "/api/snippets", "location": "json", "field_name": "content",
                 "content_type": "shell"},
                {"path_prefix": "/api/queries", "location": "query", "field_name": "sql",
                 "content_type": "sql"},
            ]})

    def _rule_payload(self, name: str, site: int, conditions: list[dict[str, object]],
                      action: str, ttl: int) -> dict[str, object]:
        """Build one declarative rule spec."""
        return {"schema_version": 1, "name": name, "scope": {"site_id": site},
                "all": conditions, "action": action, "ttl_seconds": ttl, "evidence_ids": []}

    def _fill_rules(self, client: ManagementClient) -> None:
        site = self.dataset.sites
        header = client.post("/api/rules", self._rule_payload(
            "Upgrade header block", site["one"],
            [{"field": "header", "key": "X-Probe-Block", "op": "equals", "value": "yes"}],
            "block", 86400))["id"]
        query = client.post("/api/rules", self._rule_payload(
            "Upgrade query observe", site["one"],
            [{"field": "query", "key": "probe", "op": "contains", "value": "marker"}],
            "observe", 3600))["id"]
        second = client.post("/api/rules", self._rule_payload(
            "Upgrade path observe", site["two"],
            [{"field": "path", "op": "prefix", "value": "/probe-observe"}], "observe", 3600))["id"]
        self.dataset.rules.update({"header": int(header), "query": int(query),
                                   "second": int(second)})
        client.post(f"/api/rules/{header}/activate", {"action": "block", "ttl_seconds": 86400})
        client.post(f"/api/rules/{query}/activate", {"action": "observe", "ttl_seconds": 3600})
        client.post(f"/api/rules/{second}/activate", {"action": "observe", "ttl_seconds": 3600})

    def _full_policy_spec(self) -> dict[str, object]:
        """Build a policy carrying every optional v1.0 option block."""
        obj = self.dataset.objects
        managed = dict(MANAGED_FULL)
        managed["set_id"] = self.dataset.set_id
        spec: dict[str, object] = {
            "name": "Upgrade full block", "description": "Full option coverage",
            "mode": "block", "flood_enabled": True, "bot_enabled": True,
            "block_empty_user_agent": True, "requests_per_second": 1000, "burst": 2000,
            "site_requests_per_second": 5000, "site_burst": 10000,
            "connection_limits": {"enabled": True, "max_concurrent": 500, "max_per_client": 50,
                                  "max_duration_seconds": 900, "idle_timeout_seconds": 60},
            "community_mitigations": {"enabled": True, "mode": "inherit", "update_mode": "pinned",
                                      "rule_ids": [1, 2]},
            "client_risk": CLIENT_RISK_FULL, "field_learning": {"mode": "observe"},
            "deception": DECEPTION_FULL, "deception_actions": DECEPTION_ACTIONS_FULL,
            "bot_challenge": BOT_CHALLENGE_FULL,
            "network_access": {"block_addresses": {"object_ids": [obj["blocked"]], "group_ids": []},
                               "allow_addresses": {"object_ids": [obj["office"]], "group_ids": []},
                               "block_cidrs": ["203.0.113.0/24"],
                               "allow_cidrs": ["192.0.2.0/24"], "allow_scope": "geo",
                               "geo_mode": "off", "geo_strategy": "block_selected",
                               "countries": ["US", "CA"], "unknown_country": "allow"},
            "managed_signatures": managed, "endpoint_rates": ENDPOINT_RATES_FULL,
            "groups": [{"name": "Upgrade policy group", "path_prefix": "/",
                        "methods": ["GET", "POST"],
                        "rule_ids": [self.dataset.rules["header"], self.dataset.rules["query"]]}],
        }
        return spec

    def _fill_policies(self, client: ManagementClient) -> None:
        self.dataset.set_id = str(client.get("/api/signature-sets")[0]["id"])
        full = client.post("/api/policies", {
            "spec": self._full_policy_spec(),
            "applications": [{"site_id": self.dataset.sites["one"], "source_cidrs": []}]})["id"]
        observe_spec = {
            "name": "Upgrade observe policy", "description": "Observe coverage",
            "mode": "observe", "flood_enabled": False, "bot_enabled": False,
            "block_empty_user_agent": False, "requests_per_second": 20, "burst": 60,
            "site_requests_per_second": 1000, "site_burst": 2000,
            "community_mitigations": {"enabled": True, "mode": "inherit", "update_mode": "pinned",
                                      "rule_ids": [3]},
            "managed_signatures": {"set_id": self.dataset.set_id, "mode": "observe",
                "detection_pack": True, "paranoia_level": 2, "inbound_threshold": 10,
                "body_limit_bytes": 131072, "response_mode": "observe",
                "response_body_limit_bytes": 262144, "response_body_limit_action": "reject",
                "outbound_threshold": 5, "argument_limit": 1500, "decode_inspection": "on",
                "prose_confirmation": "on", "excluded_rule_ids": [],
                "scoped_exclusions": [{"rule_ids": [942100], "path_prefix": "/api/search",
                                       "parameters": ["q"]}]},
            "groups": [],
        }
        observe = client.post("/api/policies", {
            "spec": observe_spec,
            "applications": [{"site_id": self.dataset.sites["two"], "source_cidrs": []}]})["id"]
        pinned = client.post("/api/policies", {
            "spec": {"name": "Upgrade unassigned pinned policy", "description": "Pinned selection",
                     "mode": "block", "flood_enabled": False, "bot_enabled": False,
                     "block_empty_user_agent": False, "requests_per_second": 20, "burst": 60,
                     "site_requests_per_second": 1000, "site_burst": 2000,
                     "community_mitigations": {"enabled": True, "mode": "block",
                                               "update_mode": "pinned", "rule_ids": [4, 5]},
                     "managed_signatures": {"set_id": self.dataset.set_id, "mode": "block",
                         "detection_pack": True, "paranoia_level": 1, "inbound_threshold": 5,
                         "body_limit_bytes": 65536, "response_mode": "off",
                         "excluded_rule_ids": []},
                     "groups": []},
            "applications": []})["id"]
        self.dataset.policies = [int(full), int(observe), int(pinned)]

    def _fill_administrators(self, client: ManagementClient) -> None:
        created = client.post("/api/administrators", {
            "username": OPERATOR_USER, "password": self.operator_value, "role": "operator",
            "application_scope": [self.dataset.sites["one"], self.dataset.sites["two"]]})
        self.dataset.admin_id = int(created["id"])
        second = ManagementClient(client.base)
        second.login(OPERATOR_USER, self.operator_value)
        enrolled = second.post("/api/mfa/enroll", {})
        self.dataset.totp_key = str(enrolled["secret"])
        second.post("/api/mfa/confirm", {"code": _totp_code(self.dataset.totp_key, -1)})
        third = ManagementClient(client.base)
        third.login_with_mfa(OPERATOR_USER, self.operator_value, self.dataset.totp_key)
        me = third.get("/api/me")
        if not isinstance(me, dict) or not me.get("mfa_enabled"):
            raise RuntimeError("second administrator did not enable the second factor")

    def _fill_integrations(self, client: ManagementClient) -> None:
        client.put("/api/agent-access", {"enabled": True})
        read_key = client.post("/api/agent-keys", {
            "name": "Upgrade read key", "scopes": ["read"],
            "allowed_addresses": {"object_ids": [self.dataset.objects["office"]], "group_ids": []},
            "expires_in_days": 30})["api_key"]
        config_key = client.post("/api/agent-keys", {
            "name": "Upgrade config key", "scopes": ["read", "configuration"],
            "allowed_addresses": {"object_ids": [],
                                  "group_ids": [self.dataset.groups["allowed"]]},
            "expires_in_days": 7})["api_key"]
        self.dataset.agent_keys = {"read": str(read_key), "config": str(config_key)}
        provider = client.post("/api/identity-providers", {
            "name": "Upgrade OIDC", "type": "oidc", "enabled": True,
            "secret": "upgrade-client-secret-value",
            "oidc": {"issuer": "https://idp.example.com", "client_id": "aegis-upgrade",
                     "scopes": ["openid", "profile", "email"], "groups_claim": "groups"}})["id"]
        self.dataset.idp = int(provider)
        client.put(f"/api/application-access/{self.dataset.sites['three']}", {
            "revision": 0, "enabled": True, "provider_id": provider,
            "public_origin": "https://app3.example.com", "allowed_groups": [],
            "allow_any_authenticated": True, "session_minutes": 30})

    def _fill_alerts(self, client: ManagementClient) -> None:
        self.dataset.channel = int(client.post("/api/notification-channels", {
            "name": "Upgrade webhook", "provider": "webhook", "enabled": False,
            "config": {"url": "https://alerts.example.com/aegis",
                       "secret": "0123456789abcdef0123456789abcdef",
                       "allow_private": False}})["id"])
        self.dataset.alert_rule = int(client.post("/api/alert-rules", {
            "name": "Upgrade blocked requests", "enabled": True, "kind": "blocked_volume",
            "site_id": self.dataset.sites["one"], "threshold": 1, "window_minutes": 5,
            "cooldown_minutes": 15, "channel_ids": []})["id"])

    def _fill_searches(self, client: ManagementClient) -> None:
        client.post("/api/saved-searches", {
            "name": "Upgrade blocked on app one",
            "filters": {"site_id": self.dataset.sites["one"], "blocked": True, "status": 403}})
        client.post("/api/saved-searches", {
            "name": "Upgrade allowed on app two",
            "filters": {"site_id": self.dataset.sites["two"], "host": "app2.example.com"}})

    def _dataset_summary(self) -> dict[str, object]:
        """Return counts and identifiers for the report without credentials."""
        return {
            "certificates": len(self.dataset.certificates),
            "address_objects": len(self.dataset.objects),
            "address_groups": len(self.dataset.groups),
            "sites": len(self.dataset.sites),
            "rules": len(self.dataset.rules),
            "policies": len(self.dataset.policies),
            "deleted_policies": 1 if self.dataset.deleted_policy else 0,
            "identity_providers": 1 if self.dataset.idp else 0,
            "notification_channels": 1 if self.dataset.channel else 0,
            "alert_rules": 1 if self.dataset.alert_rule else 0,
            "agent_keys": len(self.dataset.agent_keys),
            "administrators": 2 if self.dataset.admin_id else 1,
            "second_factor": bool(self.dataset.totp_key),
        }

    def _wait_effective(self, web: int, client: ManagementClient) -> None:
        """Wait until the filled policies and application gate are effective."""
        control = ProbeRequest("control", "app1.example.com", "/", "control",
                               headers=(("X-Probe-Block", "yes"),))
        gate = ProbeRequest("gate", "app3.example.com", "/", "ordinary")
        observed = (0, 0)
        for _ in range(80):
            observed = (_public_request(web, control).status, _public_request(web, gate).status)
            if observed == (403, 308):
                return
            time.sleep(0.25)
        raise RuntimeError(f"policies did not become effective: statuses {observed}")

    def _generate_traffic(self, project: str, overlay: Path, web: int,
                          client: ManagementClient) -> None:
        """Send the configured access-record volume through the public proxy."""
        total = self.options.records
        workers = min(32, max(1, total // 1000))
        chunks = _split_chunks(total, workers)
        completed = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_bulk_chunk, web, "app2.example.com", size, start)
                       for start, size in chunks]
            for future in futures:
                completed += future.result()
        self._require("upgrade data: bulk access records sent",
                             completed == total, f"sent {completed}/{total}")
        for _ in range(240):
            count = int(self._psql(project, overlay, "SELECT count(*) FROM access_logs"))
            if count >= total:
                break
            time.sleep(0.5)
        status = client.get("/api/status")
        dropped = int(status.get("dropped_access_logs", 0)) if isinstance(status, dict) else 0
        self._require("upgrade data: access records retained",
                             count >= total and dropped == 0,
                             f"rows={count}, wanted={total}, dropped={dropped}")

    def _snapshot(self, client: ManagementClient) -> dict[str, object]:
        """Read every management object endpoint into one snapshot."""
        snapshot: dict[str, object] = {}
        for path in SNAPSHOT_PATHS:
            snapshot[path] = client.get(path)
        return snapshot

    def _psql(self, project: str, overlay: Path, query: str) -> str:
        """Run one SQL statement inside the database container."""
        result = self.harness.compose(
            project, overlay, "exec", "-T", "db", "psql", "-U", "aegis_waf",
            "-d", "aegis_waf", "-tAc", query)
        return result.stdout.strip()

    def _table_counts(self, project: str, overlay: Path) -> dict[str, int]:
        """Count rows in every persistent table compared across the upgrade."""
        for table in PERSISTED_TABLES:
            if not TABLE_NAME.match(table):
                raise RuntimeError(f"unsafe table name {table!r}")
        query = " UNION ALL ".join(
            f"SELECT '{table}', count(*) FROM {table}" for table in PERSISTED_TABLES)
        raw = self._psql(project, overlay, query)
        counts: dict[str, int] = {}
        for line in raw.splitlines():
            name, separator, value = line.partition("|")
            if not separator:
                raise RuntimeError(f"bad count row {line!r}")
            counts[name] = int(value)
        missing = sorted(set(PERSISTED_TABLES) - set(counts))
        if missing:
            raise RuntimeError(f"counts missing tables: {missing}")
        return counts

    def _access_preservation(self, project: str, overlay: Path) -> dict[str, int]:
        """Record the highest access row id and total count."""
        raw = self._psql(
            project, overlay,
            "SELECT coalesce(max(id), 0) || '|' || count(*) FROM access_logs")
        highest, separator, count = raw.partition("|")
        if not separator:
            raise RuntimeError(f"bad access row state {raw!r}")
        return {"max_id": int(highest), "count": int(count)}

    def _evidence_sample(self, client: ManagementClient, project: str,
                         overlay: Path) -> list[dict[str, object]]:
        """Capture a few stored evidence samples and their API details."""
        rows: list[tuple[int, str]] = []
        for _ in range(80):
            raw = self._psql(
                project, overlay,
                "SELECT l.id, l.event_id FROM access_logs l JOIN traffic_evidence e "
                "ON e.id = l.event_id ORDER BY l.id LIMIT 3")
            rows = _parse_evidence_rows(raw)
            if rows:
                break
            time.sleep(0.25)
        if not rows:
            raise RuntimeError("no captured evidence samples were stored")
        samples: list[dict[str, object]] = []
        for row_id, event_id in rows:
            detail = client.get(f"/api/access-logs/{row_id}")
            if not isinstance(detail, dict) or detail.get("evidence") is None:
                raise RuntimeError(f"evidence detail missing for access row {row_id}")
            samples.append({"id": row_id, "event_id": event_id,
                            "evidence": detail["evidence"]})
        return samples

    def _evidence_after(self, client: ManagementClient,
                        samples: list[dict[str, object]]) -> list[dict[str, object]]:
        """Read the same evidence samples after the upgrade."""
        after: list[dict[str, object]] = []
        for sample in samples:
            detail = client.get(f"/api/access-logs/{sample['id']}")
            if not isinstance(detail, dict):
                raise RuntimeError(f"access detail missing for row {sample['id']}")
            event = detail.get("event")
            event_id = event.get("event_id") if isinstance(event, dict) else ""
            after.append({"id": sample["id"], "event_id": event_id,
                          "evidence": detail.get("evidence")})
        return after

    def _battery(self, web: int, client: ManagementClient) -> dict[str, dict[str, object]]:
        """Send the fixed request battery and collect recorded decisions."""
        decisions: dict[str, dict[str, object]] = {}
        for request in BATTERY:
            response = _public_payload(web, request)
            if response.status < 100 or response.status > 599:
                raise RuntimeError(f"battery {request.name} answered HTTP {response.status}")
            decision = _wait_decision(client, response.request_id)
            decision["response_status"] = response.status
            decisions[request.name] = decision
        return decisions

    def _pg_dump(self, project: str, overlay: Path, path: Path) -> None:
        """Write a custom-format database backup before the upgrade."""
        command = ["docker", "compose", "-p", project]
        command += test_networks.compose_file(ROOT / "compose.yaml")
        command += test_networks.compose_file(overlay)
        network = getattr(self.harness, "networks", {}).get(project)
        if network is not None:
            command += test_networks.compose_file(network.path)
        command += ["exec", "-T", "db", "pg_dump", "-U", "aegis_waf",
                    "-d", "aegis_waf", "-Fc"]
        with path.open("wb") as handle:
            result = subprocess.run(command, stdout=handle, stderr=subprocess.PIPE,
                                    timeout=300, check=False)
        if result.returncode:
            raise RuntimeError(f"pg_dump failed: {result.stderr[:300]!r}")
        self._require("upgrade data: backup captured", path.stat().st_size > 0,
                             f"backup size {path.stat().st_size}")

    def _interrupt_and_measure(self, project: str, candidate: Path) -> dict[str, object]:
        """Kill a first start while its schema migration waits, then measure a clean start."""
        self.harness.compose(project, candidate, "ps", "-q", "app")
        blocker_sql = ("BEGIN; SELECT count(*) FROM access_logs; "
                       "SELECT pg_sleep(120); COMMIT;")
        self.harness.compose(project, candidate, "exec", "-d", "db", "psql", "-U",
                             "aegis_waf", "-d", "aegis_waf", "-c", blocker_sql)
        _wait_blocker(self, project, candidate)
        self.harness.compose(project, candidate, "kill", "app")
        started = time.monotonic()
        self.harness.compose(project, candidate, "up", "-d", "--no-build", "--no-deps",
                             "--force-recreate", "app")
        blocked = _wait_migration_lock(self, project, candidate)
        schema_before, _ = _schema_state(self, project, candidate)
        waiting = _waiting_messages(self, project, candidate)
        web = self._web_port(project, candidate)
        interrupted_status = _public_status(web, "app2.example.com")
        locks = self._psql(project, candidate, _LOCK_QUERY % _LOCK_TABLES)
        self.harness.compose(project, candidate, "kill", "app")
        rolled_back = _wait_rollback(self, project, candidate)
        _terminate_blocker(self, project, candidate)
        schema_after, _ = _schema_state(self, project, candidate)
        self._require("upgrade data: interrupted first start rolls back",
                             rolled_back and schema_before == schema_after == 49,
                             f"before={schema_before}, after={schema_after}, blocked={blocked}")
        self._require("upgrade data: migration lock observed on access_logs",
                             "access_logs" in blocked and "AccessExclusiveLock" in blocked,
                             f"observed {blocked or locks}")
        clean = self._clean_start(project, candidate)
        return {"schema": {"before": schema_before, "after": clean["schema_version"]},
                "interrupt": {"migration_blocked_on": blocked, "waiting": waiting,
                              "probe_status": interrupted_status,
                              "killed_after_seconds": round(time.monotonic() - started, 3),
                              "schema_after_kill": schema_after, "rolled_back": rolled_back},
                "locks_on_large_tables": locks, "clean_start": clean}

    def _clean_start(self, project: str, overlay: Path) -> dict[str, object]:
        """Start the candidate cleanly and record first-start timing and responses."""
        started = time.monotonic()
        self.harness.compose(project, overlay, "up", "-d", "--no-build", "--no-deps",
                             "--force-recreate", "app")
        up_elapsed = time.monotonic() - started
        mgmt, web = self._ports(project, overlay)
        poll = _poll_first_start(mgmt, web, started)
        ready_time = poll["ready_seconds"]
        serving_time = poll["serving_seconds"]
        self._require("upgrade data: candidate first start completes",
                             bool(ready_time) and bool(serving_time),
                             f"ready={ready_time}, serving={serving_time}")
        schema_version, schema_count = _schema_state(self, project, overlay)
        self._require("upgrade data: schema migration applied",
                             schema_version > 49 and schema_count == schema_version,
                             f"max={schema_version}, rows={schema_count}")
        statuses = sorted({int(item["public"]) for item in poll["timeline"]})
        return {"compose_up_seconds": round(up_elapsed, 3),
                "ready_seconds": ready_time, "serving_seconds": serving_time,
                "timeline": poll["timeline"], "public_statuses": statuses,
                "requests_answered_during_start": bool(
                    [value for value in statuses if value in (200, 503)]),
                "schema_version": schema_version, "schema_rows": schema_count}

    def _old_image_attempt(self, project: str, previous: Path) -> dict[str, object]:
        """Start the old image on the upgraded database and record its outcome."""
        self.harness.compose(project, previous, "up", "-d", "--no-build", "--no-deps",
                             "--force-recreate", "app")
        mgmt, web = self._ports(project, previous)
        outcome = "refused"
        detail: dict[str, object] = {}
        for _ in range(200):
            ready = _ready_status(mgmt)
            status = _public_status(web, "app1.example.com")
            detail = {"readyz": ready, "public": status}
            if ready == 200:
                try:
                    client = ManagementClient(mgmt)
                    client.login(OWNER_USER, self.owner_value)
                    sites = client.get("/api/sites")
                    detail["sites"] = len(sites) if isinstance(sites, list) else -1
                    outcome = "served"
                except (RuntimeError, KeyError, urllib.error.URLError, OSError) as error:
                    detail["login_error"] = str(error)[:200]
                break
            time.sleep(0.1)
        if outcome == "refused":
            logs = "\n".join(self.harness.container_logs(20))
            detail["clear_message"] = _clear_log_line(logs)
            self._require("upgrade data: old image on upgraded database refused clearly",
                                 bool(detail["clear_message"]), f"outcome {detail}")
        else:
            detail["control_status"] = _public_status(web, "app1.example.com")
            blocked = _public_request(web, ProbeRequest(
                "wayback-block", "app1.example.com", "/", "control",
                headers=(("X-Probe-Block", "yes"),))).status
            detail["block_status"] = blocked
            self._require("upgrade data: old image on upgraded database served",
                                 detail.get("sites", 0) == len(self.dataset.sites),
                                 f"outcome {detail}")
        return {"outcome": outcome, "detail": detail}

    def _restore_backup(self, project: str, previous: Path, dump: Path,
                        before: BeforeFacts) -> dict[str, object]:
        """Restore the backup by the documented steps and verify the old state."""
        steps: list[str] = []
        self.harness.compose(project, previous, "stop", "app")
        steps.append("docker compose stop app")
        self.harness.compose(project, previous, "exec", "-T", "db", "psql", "-U", "aegis_waf",
                             "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                             "DROP DATABASE aegis_waf WITH (FORCE);", "-c",
                             "CREATE DATABASE aegis_waf OWNER aegis_waf;")
        steps.append("psql drop and recreate aegis_waf")
        self._pg_restore(project, previous, dump)
        steps.append("pg_restore --no-owner --exit-on-error")
        self.harness.compose(project, previous, "up", "-d", "--no-build", "--no-deps",
                             "--wait", "--wait-timeout", "180", "app")
        steps.append("docker compose up app with the earlier image")
        restored_mgmt, web = self._ports(project, previous)
        client = ManagementClient(restored_mgmt)
        client.login(OWNER_USER, self.owner_value)
        snapshot = self._snapshot(client)
        diffs = [_classify_diff(item, before.context) for item in _snapshot_diff(
            _normalized_snapshot(before.snapshot), _normalized_snapshot(snapshot))]
        real = [item for item in diffs if item.category != "runtime"]
        self._require("upgrade data: restored configuration matches before",
                             not real, f"restore differences {real[:5]}")
        counts = self._table_counts(project, previous)
        mismatched = {name: (before.counts[name], counts.get(name))
                      for name in before.counts if name != "audit_events"
                      and counts.get(name) != before.counts[name]}
        self._require("upgrade data: restored row counts match before",
                             not mismatched and counts.get("audit_events", 0)
                             >= before.counts["audit_events"],
                             f"mismatched counts {mismatched}")
        restored_requests = self._battery(web, client)
        changes, failures = _compare_requests(before.requests, restored_requests)
        self._require("upgrade data: restored request decisions match before",
                             not changes and not failures,
                             f"changed {changes[:3]}, failures {failures[:3]}")
        return {"steps": steps, "backup_bytes": dump.stat().st_size,
                "configuration_differences": len(real), "counts_match": not mismatched,
                "request_changes": changes, "request_failures": failures}

    def _pg_restore(self, project: str, overlay: Path, dump: Path) -> None:
        """Restore the custom-format backup into the recreated database."""
        command = ["docker", "compose", "-p", project]
        command += test_networks.compose_file(ROOT / "compose.yaml")
        command += test_networks.compose_file(overlay)
        network = getattr(self.harness, "networks", {}).get(project)
        if network is not None:
            command += test_networks.compose_file(network.path)
        command += ["exec", "-T", "db", "pg_restore", "-U", "aegis_waf",
                    "-d", "aegis_waf", "--no-owner", "--exit-on-error"]
        with dump.open("rb") as handle:
            result = subprocess.run(command, stdin=handle, capture_output=True, text=True,
                                    timeout=300, check=False)
        if result.returncode:
            raise RuntimeError(f"pg_restore failed: {result.stderr[:300]!r}")

    def _check_upgrade(self, check: UpgradeCheck) -> None:
        """Verify data retention, documented differences and request decisions."""
        unexpected = [item for item in check.diffs if item.category == "unexpected"]
        self._require("upgrade data: every object difference is documented",
                             not unexpected, f"unexpected {unexpected[:5]}")
        lost = {name: (check.before_counts[name], check.after_counts.get(name))
                for name in check.before_counts
                if check.after_counts.get(name, -1) < check.before_counts[name]}
        self._require("upgrade data: persisted rows retained", not lost,
                             f"row counts decreased: {lost}")
        preserved = self._count_access_rows_before(check.after_rows)
        self._require("upgrade data: pre-upgrade access rows kept",
                             preserved == check.before_rows["count"],
                             f"kept {preserved} of {check.before_rows['count']}")
        self._require("upgrade data: evidence samples unchanged",
                             _evidence_equal(check.evidence, check.evidence_after),
                             "stored evidence changed or was lost")
        self._require("upgrade data: request decisions safe",
                             not check.failures, f"request failures {check.failures[:5]}")
        self.records["interrupt"] = check.interrupt

    def _count_access_rows_before(self, after_rows: dict[str, int]) -> int:
        """Return how many rows at or below the old maximum id remain."""
        return int(after_rows.get("preserved_count", 0))


class UpdateProtectionStep:
    """Run the short form of the four-policy update protection comparison."""

    def __init__(self, harness: object, previous: str, candidate: str) -> None:
        self.harness = harness
        self.previous = previous
        self.candidate = candidate

    def execute(self) -> None:
        """Run the small blocked-feed comparison and record its checks."""
        import update_protection

        out_dir = Path(self.harness.temp) / "update-protection"
        result = update_protection.run_comparison(update_protection.ComparisonOptions(
            previous_image=self.previous, candidate_image=self.candidate, out_dir=out_dir,
            feed_mode="blocked", profile="small", use_gotestwaf=False))
        summary = update_protection.protection_summary(result)
        report = {"options": {"previous": self.previous, "candidate": self.candidate,
                              "profile": "small", "feed_mode": "blocked"},
                  "summary": summary}
        if isinstance(self.harness.records, dict):
            self.harness.records["update_protection"] = report
        self.harness.require(
            "update protection: every request recorded before and after",
            summary["complete"], "request names differ between sides")
        self.harness.require(
            "update protection: refused attacks stay refused",
            not summary["lost_attack_names"],
            f"{len(summary['lost_attack_names'])} refused attacks pass after the update")
        pinned_failure = ("pinned policy rule count changed"
                          if not summary["pinned_count_unchanged"]
                          else "pinned policy rule set changed")
        self.harness.require(
            "update protection: pinned policies keep their rule set",
            summary["pinned_unchanged"], pinned_failure)
        self.harness.require(
            "update protection: following policies keep all available",
            summary["follow_selection_kept"], "following policy selection not kept")
        self.harness.require(
            "update protection: every community rule still refuses its own sample request",
            summary["community_samples_kept"],
            "one or more community rule samples lost their own refusal")


_LOCK_TABLES = ("('access_logs','traffic_evidence','alerts','audit_events','policies',"
                "'policy_revisions','rules','rule_revisions')")
_LOCK_QUERY = (
    "SELECT coalesce(string_agg(entry, ', ' ORDER BY entry), '') FROM ("
    "SELECT DISTINCT l.mode || ' ' || c.relname || CASE WHEN l.granted THEN '' "
    "ELSE ' (waiting)' END AS entry FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
    "WHERE c.relname IN %s AND l.pid <> pg_backend_pid()) locked")
_WAIT_QUERY = (
    "SELECT coalesce(string_agg(DISTINCT coalesce(a.wait_event_type,'') || ':' || "
    "coalesce(a.wait_event,'') || ' relation=' || c.relname || ' mode=' || l.mode, ', '), '') "
    "FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
    "JOIN pg_stat_activity a ON a.pid = l.pid "
    "WHERE NOT l.granted AND l.pid <> pg_backend_pid()")


def _split_chunks(total: int, workers: int) -> list[tuple[int, int]]:
    """Split a record count into per-worker start offsets and sizes."""
    base, extra = divmod(total, workers)
    chunks: list[tuple[int, int]] = []
    start = 0
    for index in range(workers):
        size = base + (1 if index < extra else 0)
        if size:
            chunks.append((start, size))
            start += size
    return chunks


def _bulk_chunk(port: int, host: str, count: int, start: int) -> int:
    """Send a contiguous run of ordinary requests on one keep-alive connection."""
    with contextlib.closing(http.client.HTTPConnection(
            "127.0.0.1", port, timeout=30)) as connection:
        for offset in range(count):
            path = f"/probe-bulk/{start + offset}?q=upgrade-data"
            connection.request("GET", path, headers={"Host": host, "User-Agent": USER_AGENT})
            response = connection.getresponse()
            response.read()
            if response.status != 200:
                raise RuntimeError(f"bulk request {path} answered HTTP {response.status}")
    return count


def _append_timeline(timeline: list[dict[str, object]], elapsed: float,
                     ready: int, public: int) -> None:
    """Append one first-start timeline entry when a status changes."""
    last = timeline[-1] if timeline else None
    if last is None or (last["readyz"], last["public"]) != (ready, public):
        timeline.append({"seconds": elapsed, "readyz": ready, "public": public})


def _poll_first_start(mgmt: str, web: int, started: float) -> dict[str, object]:
    """Poll readiness and public service until the candidate first start is up."""
    timeline: list[dict[str, object]] = []
    ready_time = 0.0
    serving_time = 0.0
    for _ in range(600):
        elapsed = round(time.monotonic() - started, 3)
        ready = _ready_status(mgmt)
        public = _public_status(web, "app2.example.com")
        _append_timeline(timeline, elapsed, ready, public)
        if ready == 200:
            ready_time = ready_time or elapsed
        if public == 200:
            serving_time = serving_time or elapsed
        if ready == 200 and public == 200:
            break
        time.sleep(0.1)
    return {"timeline": timeline, "ready_seconds": ready_time, "serving_seconds": serving_time}


def _parse_evidence_rows(raw: str) -> list[tuple[int, str]]:
    """Parse access-row id and evidence id pairs from psql output."""
    rows: list[tuple[int, str]] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        left, separator, right = line.partition("|")
        if not separator or not right:
            raise RuntimeError(f"bad evidence row {line!r}")
        rows.append((int(left), right))
    return rows


def _psql_ready(step: UpgradeDataStep, project: str, overlay: Path, query: str) -> str:
    """Run one readiness or lock SQL statement through the step's database."""
    return step._psql(project, overlay, query)


def _wait_blocker(step: UpgradeDataStep, project: str, overlay: Path) -> None:
    """Wait until the open read transaction holds its access_logs lock."""
    for _ in range(100):
        active = int(_psql_ready(
            step, project, overlay,
            "SELECT count(*) FROM pg_stat_activity WHERE datname = 'aegis_waf' "
            "AND pid <> pg_backend_pid() AND query LIKE '%pg_sleep%' AND state = 'active'"))
        if active > 0:
            return
        time.sleep(0.1)
    raise RuntimeError("the access_logs read transaction did not start")


def _wait_migration_lock(step: UpgradeDataStep, project: str, overlay: Path) -> str:
    """Wait until the schema migration requests its access_logs table lock."""
    locks = ""
    for _ in range(400):
        locks = _psql_ready(step, project, overlay, _LOCK_QUERY % _LOCK_TABLES)
        if "AccessExclusiveLock access_logs (waiting)" in locks:
            return locks
        time.sleep(0.05)
    raise RuntimeError(f"migration did not wait on access_logs: {locks!r}")


def _waiting_messages(step: UpgradeDataStep, project: str, overlay: Path) -> str:
    """Describe the lock wait event currently blocking another backend."""
    return _psql_ready(step, project, overlay, _WAIT_QUERY)


def _schema_state(step: UpgradeDataStep, project: str, overlay: Path) -> tuple[int, int]:
    """Return the highest applied schema version and its row count."""
    raw = _psql_ready(
        step, project, overlay,
        "SELECT coalesce(max(version), 0) || '|' || count(*) FROM schema_version")
    highest, separator, count = raw.partition("|")
    if not separator:
        raise RuntimeError(f"bad schema state {raw!r}")
    return int(highest), int(count)


def _wait_rollback(step: UpgradeDataStep, project: str, overlay: Path) -> bool:
    """Wait for the killed migration to roll back and release its lock wait."""
    query = ("SELECT (SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
             "WHERE c.relname = 'access_logs' AND NOT l.granted AND l.pid <> pg_backend_pid()) "
             "|| '|' || (SELECT coalesce(max(version), 0) FROM schema_version)")
    waiting = 1
    highest = 0
    for _ in range(200):
        raw = _psql_ready(step, project, overlay, query)
        left, separator, right = raw.partition("|")
        if not separator:
            raise RuntimeError(f"bad rollback state {raw!r}")
        waiting, highest = int(left), int(right)
        if waiting == 0:
            return highest == 49
        time.sleep(0.1)
    return waiting == 0 and highest == 49


def _terminate_blocker(step: UpgradeDataStep, project: str, overlay: Path) -> None:
    """End the held read transaction so the lock disappears."""
    _psql_ready(
        step, project, overlay,
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        "WHERE datname = 'aegis_waf' AND pid <> pg_backend_pid() "
        "AND query LIKE '%pg_sleep%'")
    for _ in range(100):
        active = int(_psql_ready(
            step, project, overlay,
            "SELECT count(*) FROM pg_stat_activity WHERE datname = 'aegis_waf' "
            "AND pid <> pg_backend_pid() AND query LIKE '%pg_sleep%'"))
        if active == 0:
            return
        time.sleep(0.1)
    raise RuntimeError("the access_logs read transaction did not end")


def _clear_log_line(logs: str) -> str:
    """Return a refusal-worded startup line from container logs, or empty when none matched."""
    lines = [line.strip() for line in logs.splitlines() if line.strip()]
    for line in reversed(lines):
        lowered = line.lower()
        if any(word in lowered for word in ("error", "fatal", "refus", "schema", "newer")):
            return line[:300]
    return ""


def _control_change(before: dict[str, object], after: dict[str, object]) -> tuple[str, str]:
    """Classify a changed control request decision."""
    if not before.get("blocked") or not after.get("blocked"):
        return "failure", "control request was not refused"
    return "documented", "control request stays refused; matched details may change"


def _ordinary_change(before: dict[str, object], after: dict[str, object]) -> tuple[str, str]:
    """Classify a changed ordinary request decision."""
    if before.get("status") != after.get("status"):
        return "failure", "ordinary request status changed"
    if after.get("blocked"):
        return "failure", "ordinary request became blocked"
    return "documented", "ordinary decision metadata changed"


def _classify_request_change(request: ProbeRequest, before: dict[str, object],
                             after: dict[str, object]) -> tuple[str, str]:
    """Classify one changed request decision as safe or failing."""
    if before.get("blocked") and not after.get("blocked"):
        return "failure", "previously refused request is now allowed"
    if request.kind == "control":
        category, reason = _control_change(before, after)
        return category, reason
    if request.kind == "ordinary":
        category, reason = _ordinary_change(before, after)
        return category, reason
    if not before.get("blocked") and after.get("blocked"):
        return "documented", "attack newly refused by the candidate"
    if before.get("blocked"):
        return "documented", "refused attack stays refused; matched details may change"
    return "documented", "attack decision metadata changed"


def _compare_requests(before: dict[str, dict[str, object]],
                      after: dict[str, dict[str, object]]) -> tuple[
                          list[dict[str, object]], list[str]]:
    """Compare the fixed battery's decisions and return changes and failures."""
    changes: list[dict[str, object]] = []
    failures: list[str] = []
    for request in BATTERY:
        old = before.get(request.name)
        new = after.get(request.name)
        if old is None or new is None:
            failures.append(f"{request.name}: missing recorded decision")
            continue
        if old == new:
            continue
        category, reason = _classify_request_change(request, old, new)
        changes.append({"name": request.name, "kind": request.kind, "category": category,
                        "reason": reason, "before": old, "after": new})
        if category == "failure":
            failures.append(f"{request.name}: {reason} ({old} -> {new})")
    return changes, failures


def _evidence_equal(before: list[dict[str, object]],
                    after: list[dict[str, object]]) -> bool:
    """True when every sampled access row and its stored evidence is unchanged."""
    if len(before) != len(after):
        return False
    for old, new in zip(before, after):
        if old.get("id") != new.get("id") or old.get("event_id") != new.get("event_id"):
            return False
        if old.get("evidence") != new.get("evidence"):
            return False
    return True
