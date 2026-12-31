#!/usr/bin/env python3
"""Discover and combine the management capabilities of Aegis images.

The comparison tools run the same benchmark harnesses against two images, for
example the newest finished release and the newest main build. A release image
does not support every management-API field or benchmark feature the newest
checkout uses. This module probes a running image for the features the
comparison harnesses depend on, merges the capabilities of two images so both
runs use the same supported input, and describes the parts left out. A
left-out part is never counted as passed by the harnesses that read this
document.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import NamedTuple

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import dashboard_assets  # noqa: E402

SCHEMA_VERSION = 1
DECLARATION_CONTENT_TYPES = ("rich-text", "shell", "sql", "code", "markdown", "theme-css")
DEFAULT_POLICY_RULE_LIMIT = 100
RULE_LIMIT_PATTERN = re.compile(r"at most (\d+) rules per policy")
PROBE_HOST = "capability-probe.example.com"
PROBE_TAGS = ("dashboard", "declarations", "contract_import", "contract_enforcement", "policy")
CAPABILITY_BOOLEANS = ("declaration_import_hosts", "api_contract_import",
                       "api_contract_enforcement", "policy_selection")
PROBE_REQUEST_TIMEOUT_SECONDS = 60
DEFAULT_CAPABILITIES: dict = {
    "schema_version": SCHEMA_VERSION,
    "dashboard_layout": "hashed",
    "dashboard_hashed_layout": True,
    "declaration_content_types": list(DECLARATION_CONTENT_TYPES),
    "declaration_import_hosts": True,
    "api_contract_import": True,
    "api_contract_enforcement": True,
    "policy_selection": True,
    "policy_rule_limit": DEFAULT_POLICY_RULE_LIMIT,
    "community_follow_rules": 0,
}


class Result(NamedTuple):
    """Return matrix for fallible steps."""

    status: bool
    output: object = None
    error: str | None = None


def _error_text(data: object) -> str:
    """Return the error message of a JSON API answer, or an empty string."""
    if isinstance(data, dict) and isinstance(data.get("error"), str):
        return str(data["error"])
    return ""


def _normalize_layout(source: dict, caps: dict) -> None:
    """Fill the dashboard layout keys of one capability document in place."""
    if "dashboard_layout" in source:
        layout = str(source.get("dashboard_layout") or "unknown")
        caps["dashboard_layout"] = layout
        caps["dashboard_hashed_layout"] = layout == "hashed"
    elif "dashboard_hashed_layout" in source:
        hashed = bool(source["dashboard_hashed_layout"])
        caps["dashboard_hashed_layout"] = hashed
        caps["dashboard_layout"] = "hashed" if hashed else "flat"
    else:
        caps["dashboard_layout"] = "hashed"
        caps["dashboard_hashed_layout"] = True


def normalize_capabilities(document: object) -> dict:
    """Return one capability document with every known key filled in.

    Missing keys keep the behaviour of an image that supports everything, so a
    partial hand-written file never silently omits a check. A probed document
    carries every key explicitly.
    """
    source = dict(document) if isinstance(document, dict) else {}
    caps = dict(DEFAULT_CAPABILITIES)
    caps["declaration_content_types"] = list(DEFAULT_CAPABILITIES["declaration_content_types"])
    caps.update(source)
    _normalize_layout(source, caps)
    caps["declaration_content_types"] = sorted(
        {str(value) for value in caps.get("declaration_content_types") or []})
    caps["policy_rule_limit"] = int(caps.get("policy_rule_limit") or DEFAULT_POLICY_RULE_LIMIT)
    caps["community_follow_rules"] = int(caps.get("community_follow_rules") or 0)
    for key in CAPABILITY_BOOLEANS:
        caps[key] = bool(caps.get(key))
    caps["schema_version"] = SCHEMA_VERSION
    return caps


def _merged_layout(documents: list[dict]) -> str:
    """Return the most restrictive dashboard layout among documents."""
    layouts = [str(item.get("dashboard_layout") or "unknown") for item in documents]
    if all(layout == "hashed" for layout in layouts):
        return "hashed"
    if any(layout == "flat" for layout in layouts):
        return "flat"
    return "unknown"


def _common_content_types(documents: list[dict]) -> list[str]:
    """Return the declaration content types every document supports."""
    allowed = set(DECLARATION_CONTENT_TYPES)
    for item in documents:
        allowed &= set(item.get("declaration_content_types") or [])
    return sorted(allowed)


def _merged_rule_limit(documents: list[dict]) -> int:
    """Return the lowest policy rule limit among documents."""
    return min(int(item.get("policy_rule_limit") or DEFAULT_POLICY_RULE_LIMIT)
               for item in documents)


def _merged_follow_rules(documents: list[dict]) -> int:
    """Return the highest following-community rule count among documents."""
    return max(int(item.get("community_follow_rules") or 0) for item in documents)


def _merge_identity(documents: list[dict]) -> dict:
    """Return the image names and per-image documents of a merge."""
    return {"images": [item.get("image") for item in documents],
            "per_image": {str(item.get("image")): item for item in documents}}


def merge_capabilities(documents: list[object]) -> dict:
    """Intersect capability documents so every image uses the same input."""
    normal = [normalize_capabilities(document) for document in documents if document]
    if not normal:
        return normalize_capabilities({})
    merged: dict = {"schema_version": SCHEMA_VERSION}
    for key in CAPABILITY_BOOLEANS:
        merged[key] = all(bool(item.get(key)) for item in normal)
    merged["declaration_content_types"] = _common_content_types(normal)
    merged["policy_rule_limit"] = _merged_rule_limit(normal)
    merged["community_follow_rules"] = _merged_follow_rules(normal)
    layout = _merged_layout(normal)
    merged["dashboard_layout"] = layout
    merged["dashboard_hashed_layout"] = layout == "hashed"
    merged.update(_merge_identity(normal))
    return merged


def load_capabilities(path: Path) -> dict:
    """Load one saved capability JSON file and fill in every known key."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read capability file {path}: {error}") from error
    if not isinstance(document, dict):
        raise ValueError(f"capability file {path} is not a JSON object")
    return normalize_capabilities(document)


def write_capabilities(path: Path, document: dict) -> None:
    """Write one capability document as pretty JSON."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"cannot write capability file {path}: {error}") from error


def declaration_left_out_reason(declaration: dict, capabilities: dict) -> str:
    """Return why one application declaration is unsupported, or an empty string."""
    content_type = str(declaration.get("content_type") or "rich-text")
    supported = capabilities.get("declaration_content_types") or []
    if content_type not in supported:
        return f"the image does not support the {content_type} declaration content type"
    if declaration.get("import_hosts") and not capabilities.get("declaration_import_hosts"):
        return "the image does not support the import_hosts declaration field"
    return ""


def _probe_declaration_type(call, path: str, content_type: str,
                            revision: int) -> tuple[bool, int]:
    """Try saving one probe declaration of a content type."""
    payload = {"declarations": [{"path_prefix": "/.aegis-capability-probe", "location": "form",
                                 "field_name": "probe", "content_type": content_type}],
               "revision": revision}
    status, data = call("PUT", path, payload)
    if status == 200:
        return True, revision + 1
    if status != 400:
        raise RuntimeError(f"PUT {path} with {content_type}: HTTP {status} — {data!r}")
    return False, revision


def _probe_import_hosts(call, path: str, revision: int) -> tuple[bool, int]:
    """Try saving one theme-css declaration carrying an import host."""
    payload = {"declarations": [{"path_prefix": "/.aegis-capability-probe", "location": "form",
                                 "field_name": "probe", "content_type": "theme-css",
                                 "import_hosts": ["example.com"]}],
               "revision": revision}
    status, data = call("PUT", path, payload)
    if status == 200:
        return True, revision + 1
    if status != 400:
        raise RuntimeError(f"PUT {path} with import_hosts: HTTP {status} — {data!r}")
    return False, revision


def _restore_declarations(call, path: str, saved: list, revision: int) -> None:
    """Restore the application's saved declaration set after probing."""
    status, data = call("PUT", path, {"declarations": saved, "revision": revision})
    if status != 200:
        raise RuntimeError(f"PUT {path} restoring declarations: HTTP {status} — {data!r}")


def probe_declarations(call, site_id: int) -> dict:
    """Probe the declaration content types and import_hosts support of one image."""
    path = f"/api/application-declarations/{site_id}"
    status, current = call("GET", path)
    if status != 200 or not isinstance(current, dict):
        raise RuntimeError(f"GET {path}: HTTP {status} — {current!r}")
    revision = int(current.get("revision") or 0)
    saved = current.get("declarations") or []
    supported: list[str] = []
    changed = False
    for content_type in DECLARATION_CONTENT_TYPES:
        accepted, revision = _probe_declaration_type(call, path, content_type, revision)
        if accepted:
            supported.append(content_type)
            changed = True
    import_hosts = False
    if "theme-css" in supported:
        import_hosts, revision = _probe_import_hosts(call, path, revision)
        changed = changed or import_hosts
    if changed:
        _restore_declarations(call, path, saved, revision)
    return {"declaration_content_types": supported, "declaration_import_hosts": import_hosts}


def probe_contract_import(call, site_id: int) -> bool:
    """Return whether the image accepts an API contract document import."""
    document = {"openapi": "3.0.3", "info": {"title": "Capability probe", "version": "1"},
                "paths": {"/probe": {"get": {"responses": {"200": {"description": "OK"}}}}}}
    status, data = call("POST", f"/api/sites/{site_id}/api-contract", {"document": document})
    if status in (200, 201):
        return True
    if status in (400, 404, 405, 415, 501):
        return False
    raise RuntimeError(f"POST /api/sites/{site_id}/api-contract: HTTP {status} — {data!r}")


def probe_contract_enforcement(call, site_id: int) -> bool:
    """Return whether the image exposes the API contract enforcement switch."""
    status, data = call("GET", f"/api/sites/{site_id}/api-contract/enforcement")
    if status == 200:
        return True
    if status == 404:
        return False
    raise RuntimeError(f"GET /api/sites/{site_id}/api-contract/enforcement: HTTP {status} — {data!r}")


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


def _policy_write_spec(spec: dict) -> dict:
    """Translate one stored policy view into the write shape the API accepts."""
    out = {key: value for key, value in spec.items()
           if key not in ("groups", "community_mitigations")}
    out["groups"] = [_group_write(group) for group in spec.get("groups") or []]
    community = spec.get("community_mitigations")
    if community is not None:
        out["community_mitigations"] = _community_write(community)
    return out


def _baseline_view(call) -> dict:
    """Return the bundled Block baseline policy view through the management API."""
    status, policies = call("GET", "/api/policies")
    if status != 200 or not isinstance(policies, list):
        raise RuntimeError(f"GET /api/policies: HTTP {status} — {policies!r}")
    for policy in policies:
        if isinstance(policy, dict) and policy.get("built_in"):
            spec = policy.get("spec") or {}
            if spec.get("name") == "Baseline protection":
                return policy
    raise RuntimeError("the bundled Block baseline policy was not found")


def _delete_policy(call, policy_id: object, revision: int | None = None) -> None:
    """Delete one probe policy after reading its current revision."""
    if not isinstance(policy_id, int):
        return
    if revision is None:
        status, current = call("GET", f"/api/policies/{policy_id}")
        if status == 404:
            return
        if status != 200 or not isinstance(current, dict):
            raise RuntimeError(f"GET /api/policies/{policy_id}: HTTP {status} — {current!r}")
        revision = int(current.get("revision") or 0)
    status, data = call("DELETE", f"/api/policies/{policy_id}", {"revision": revision})
    if status not in (200, 204, 404):
        raise RuntimeError(f"DELETE /api/policies/{policy_id}: HTTP {status} — {data!r}")


def _create_probe_policy(call, body: dict) -> tuple[int, object]:
    """Post one unassigned probe policy and return its status and answer."""
    return call("POST", "/api/policies", {"spec": body, "revision": 0, "applications": []})


def probe_policy(call, baseline_view: dict) -> dict:
    """Probe the community selection field and the policy rule limit."""
    spec = baseline_view.get("spec") or {}
    community = spec.get("community_mitigations") or {}
    follow_rules = len(community.get("rules") or []) if community.get("enabled") else 0
    body = _policy_write_spec(spec)
    body["name"] = "Capability probe selection"
    body["groups"] = []
    body["community_mitigations"] = {"enabled": False, "mode": "inherit",
                                     "update_mode": "follow", "selection": "recommended"}
    status, data = _create_probe_policy(call, body)
    selection = False
    if status == 200:
        selection = True
        if isinstance(data, dict):
            _delete_policy(call, data.get("id"))
    elif status == 400:
        if "selection" not in _error_text(data):
            raise RuntimeError(f"POST /api/policies with selection: HTTP {status} — {data!r}")
    else:
        raise RuntimeError(f"POST /api/policies with selection: HTTP {status} — {data!r}")
    rule_limit = probe_policy_rule_limit(call, baseline_view)
    return {"policy_selection": selection,
            "policy_rule_limit": rule_limit if rule_limit is not None else DEFAULT_POLICY_RULE_LIMIT,
            "community_follow_rules": follow_rules}


def probe_policy_rule_limit(call, baseline_view: dict) -> int | None:
    """Return the policy rule limit the image states, or None when unknown."""
    for candidate in (101, 201, 501, 1001, 5001):
        body = _policy_write_spec(baseline_view.get("spec") or {})
        body["name"] = f"Capability probe {candidate} rules"
        body["community_mitigations"] = {"enabled": False, "mode": "inherit",
                                         "update_mode": "pinned", "rule_ids": []}
        body["groups"] = [{"name": "Probe", "path_prefix": "", "methods": [],
                           "rule_ids": list(range(1, candidate + 1))}]
        status, data = _create_probe_policy(call, body)
        if status == 200:
            if isinstance(data, dict):
                _delete_policy(call, data.get("id"))
            continue
        answer = _error_text(data)
        match = RULE_LIMIT_PATTERN.search(answer)
        if match:
            return int(match.group(1))
        if status in (400, 409) and "rule" in answer.lower():
            continue
        raise RuntimeError(f"POST /api/policies with {candidate} rules: HTTP {status} — {data!r}")
    return None


def probe_capabilities(call, page_html: str, site_id: int,
                       include: tuple[str, ...] = PROBE_TAGS) -> dict:
    """Probe the requested capability groups of one running image."""
    selected = set(include)
    results: dict = {}
    if "dashboard" in selected:
        layout = dashboard_assets.page_layout(page_html)
        results["dashboard_layout"] = layout
        results["dashboard_hashed_layout"] = layout == "hashed"
    if "declarations" in selected:
        results.update(probe_declarations(call, site_id))
    if "contract_import" in selected:
        results["api_contract_import"] = probe_contract_import(call, site_id)
    if "contract_enforcement" in selected:
        results["api_contract_enforcement"] = probe_contract_enforcement(call, site_id)
    if "policy" in selected:
        results.update(probe_policy(call, _baseline_view(call)))
    return results


def raw_call(api) -> object:
    """Return a status-returning management-API call for one login session."""
    def call(method: str, path: str, body: object = None) -> tuple[int, object]:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        url = f"http://127.0.0.1:{api.stack.port(api.service, 9090)}{path}"
        request = urllib.request.Request(
            url, data=payload, method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf",
                     "X-CSRF-Token": api.csrf})
        try:
            response = api.opener.open(request, timeout=PROBE_REQUEST_TIMEOUT_SECONDS)
        except urllib.error.HTTPError as error:
            response = error
        with contextlib.closing(response):
            raw = response.read()
            try:
                data = json.loads(raw) if raw else None
            except ValueError:
                data = {"error": raw[:400].decode("utf-8", "replace")}
            return int(response.status), data
    return call


def _image_provenance(image: str) -> dict:
    """Return the image id and source revision label of one local image."""
    import resource_exhaustion_lib as rx
    data = json.loads(rx.run_command(["docker", "image", "inspect", image], timeout=60))[0]
    return {"image": image, "image_id": str(data.get("Id", "")),
            "source_revision": str(data.get("Config", {}).get("Labels", {}).get(
                "org.opencontainers.image.revision", "local build"))}


def probe_image(image: str) -> dict:
    """Boot one isolated stack on the image and probe every capability."""
    import resource_exhaustion_lib as rx
    with rx.open_stack(image) as stack:
        api = rx.ManagementAPI(stack, "app")
        call = raw_call(api)
        password = secrets.token_urlsafe(24)
        secret = (stack.secret_dir / "bootstrap_secret").read_text(encoding="utf-8").strip()
        status, data = call("POST", "/api/setup", {
            "username": "capability-admin", "password": password, "secret": secret})
        if status != 201:
            raise RuntimeError(f"POST /api/setup: HTTP {status} — {data!r}")
        status, data = call("POST", "/api/login", {"username": "capability-admin", "password": password})
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(f"POST /api/login: HTTP {status} — {data!r}")
        api.csrf = str(data.get("csrf") or "")
        status, site = call("POST", "/api/sites", {
            "initial_policy_id": 0, "name": "Capability probe", "hostnames": [PROBE_HOST],
            "upstream": "http://upstream:8000", "redirect_https": False,
            "preserve_host": True, "enabled": True})
        if status != 200 or not isinstance(site, dict):
            raise RuntimeError(f"POST /api/sites: HTTP {status} — {site!r}")
        site_id = int(site["id"])
        port_number = stack.port("app", 9090)
        page_html = dashboard_assets.fetch_console_asset(port_number, "/").decode("utf-8", "replace")
        capabilities = probe_capabilities(call, page_html, site_id)
        capabilities.update(_image_provenance(image))
    return normalize_capabilities(capabilities)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for probing or merging capability files."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  %(prog)s --image aegis-waf:v1.0.1 --out /tmp/capabilities.json\n"
               "  %(prog)s --merge /tmp/before.json /tmp/after.json --out /tmp/shared.json")
    parser.add_argument("--image", default="", help="local Aegis image tag to probe")
    parser.add_argument("--merge", nargs="+", default=[], metavar="FILE",
                        help="merge saved capability files instead of probing an image")
    parser.add_argument("--out", default="image-capabilities.json",
                        help="output capability JSON file (default: %(default)s)")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Probe one image or merge saved capability files, returning the exit code."""
    parser = build_parser()
    if (argv is None and len(sys.argv) == 1) or argv == []:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    if bool(args.image) == bool(args.merge):
        parser.error("provide either --image or --merge, not both")
    try:
        if args.merge:
            documents = [load_capabilities(Path(path)) for path in args.merge]
            result = merge_capabilities(documents)
        else:
            result = probe_image(args.image)
        write_capabilities(Path(args.out), result)
    except (RuntimeError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"capabilities: {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
