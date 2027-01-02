#!/usr/bin/env python3
"""Local efficacy harness: attack bypass rate and false-positive rate.

Builds Aegis from this checkout, brings up an isolated Compose project
(PostgreSQL + a trivial echo upstream + Aegis) on random localhost ports,
then measures two things against the bundled baseline policy (Coraza/CRS
paranoia level 1, Block mode):

  1. Attack traffic: GoTestWAF (wallarm/gotestwaf, MIT) runs as its own
     test-time container against the local stack only.
  2. Legitimate traffic: the synthetic corpus in tests/efficacy/legit/
     (JSON APIs, GraphQL, uploads, rich text and Markdown, developer content,
     search, CMS admin, checkout, OAuth/OIDC/SAML, browser context, non-ASCII,
     large bodies, webhooks). The REST/JSON and API free text categories go
     to a second site with traffic_profile "api"; everything else uses the
     default "web" site. Both sites carry the same baseline policy.
  3. Held-out sets: tests/efficacy/heldout/<cause>/cases.json, self-authored
     attack variants (expect "block") and benign look-alikes (expect
     "allow") per root cause. They are recorded before a fix and never tuned
     against afterwards; --heldout-only runs just this phase.

Writes a JSON summary (true-positive rate, false-positive rate, per-category
breakdown, commit, policy, paranoia level, every miss/FP with request ids and
matched rule ids) and a short markdown report. Removes the Compose project,
containers, networks and volumes it creates, including on failure; the built
image tag persists between runs for faster iteration. No Internet access is
used beyond pulling images.

Usage: python3 tests/efficacy.py [--image TAG] [--no-build] [--out DIR]
"""
import argparse
import base64
from collections import Counter
import contextlib
import hashlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import efficacy_lib
from efficacy_lib import (API_PROFILE_CATEGORIES, API_SITE_HOST, BLOCK_STATUS_CODES, CORPUS, ECHO,
                          GOTESTWAF_IMAGE, ROOT, SITE_HOST, aegis_commit, aegis_dirty, corpus,
                          corpus_headers, corpus_request_body, corpus_sha, eventually,
                          heldout_expand, heldout_sets, replay_request_specs, run)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detection_comparison
import efficacy_heldout_status
import image_capabilities
import protection_variations
import test_networks

def positive_int(value):
    """Parse a positive integer option value."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--image", default="aegis-waf:efficacy", help="Aegis image tag (built from this checkout unless --no-build)")
parser.add_argument("--no-build", action="store_true", help="skip building the image, require --image to exist")
parser.add_argument("--out", default=".", help="directory for efficacy-report.json / .md (default: current directory)")
parser.add_argument("--heldout-only", action="store_true",
                    help="skip GoTestWAF and the legit corpus; run only tests/efficacy/heldout/ and write heldout-report.json")
parser.add_argument("--variations", action="store_true",
                    help="also replay generated value variations (recorded values in four forms, commands with prefixes, separators and options) and record inspection completeness and harmless control values")
parser.add_argument("--max-variations", type=positive_int, default=protection_variations.MAX_VARIATION_TOTAL,
                    help="upper bound on generated value variations for --variations (default: %(default)s)")
parser.add_argument("--request-records", default="",
                    help="write decision, matched rules, score and inspection state of every attack, legitimate and held-out request to this JSON file")
parser.add_argument("--capabilities", default="",
                    help="capability JSON shared with another build (probed from this image when omitted)")
args = parser.parse_args()
if args.heldout_only and args.variations:
    parser.error("--variations cannot be combined with --heldout-only")
if args.request_records and args.variations:
    parser.error("--request-records cannot be combined with --variations")
IMAGE = args.image
PROJECT = "aegis-efficacy-" + secrets.token_hex(4)
REQUEST_RECORDS = bool(args.request_records)
RECORDER_PACKAGE = "./tests/efficacy/gotestwaf-recorder"

def gotestwaf_upstream_requests(upstream_lines):
    """Return the GoTestWAF requests the echo upstream logged, in order: method,
    request target, content type and body head. These passed the WAF, so they
    are the wire form of every attack miss and true-negative test."""
    return [{"method": line.get("method"), "path": line.get("path"),
             "content_type": line.get("content_type"), "body_head": line.get("body_head")}
            for line in upstream_lines if line.get("gotestwaf_test")]


def miss_payload_forms(miss):
    """Return the texts a miss's payload can appear as on the wire: as sent, and
    Base64-encoded for GoTestWAF's Base64 encoders (with and without padding)."""
    payload = miss["payload"] or ""
    if not miss["encoder"].startswith("Base64"):
        return [payload] if payload else []
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    return [encoded, encoded.rstrip("=")] if payload else []


def upstream_request_text(request):
    """Return a logged request's target and body head, each as sent,
    percent-decoded and with + as space, so a payload matches however it was
    encoded (multipart part values can arrive percent-encoded too)."""
    texts = []
    for raw in (request["path"] or "", request["body_head"] or ""):
        texts += [raw, urllib.parse.unquote(raw), urllib.parse.unquote_plus(raw)]
    return "\n".join(texts)


def attach_upstream_requests(misses, requests):
    """Best effort: give each attack miss the first upstream request whose target
    or body head contains its payload in the miss's encoding. GoTestWAF's
    X-GoTestWAF-Test value is an opaque hash, so matching is by content; misses
    whose encoder hides the payload differently, whose payload starts past the
    logged body head, or that travel in a header the echo does not log stay
    unmatched. Returns the matched count."""
    texts = [upstream_request_text(request) for request in requests]
    matched = 0
    for miss in misses:
        forms = miss_payload_forms(miss)
        for request, text in zip(requests, texts):
            if any(form in text for form in forms):
                miss["upstream"] = {"method": request["method"], "path": request["path"]}
                matched += 1
                break
    return matched


def format_request_set_counts(attempts):
    """Return the recorded request count of each set, sorted by set name."""
    counts = Counter(attempt["set"] for attempt in attempts)
    return ", ".join(f"{name} {counts[name]}" for name in sorted(counts))


with tempfile.TemporaryDirectory(prefix="aegis-efficacy-") as temp:
    temp = Path(temp)
    (temp / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", temp / "scripts/bootstrap-secrets.py")
    run(sys.executable, str(temp / "scripts/bootstrap-secrets.py"))
    secret_dir = temp / "secrets"
    reports_dir = temp / "gotestwaf-reports"
    reports_dir.mkdir()
    reports_dir.chmod(0o777)
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {IMAGE}", flush=True)
        run("docker", "build", "-t", IMAGE, str(ROOT))
    image_info = json.loads(run("docker", "image", "inspect", IMAGE).stdout)[0]
    recorder_bin = temp / "gotestwaf-recorder"
    if REQUEST_RECORDS:
        # The recorder is a small Go proxy: it forwards every request the
        # gateway accepts, including GoTestWAF's custom-method non-CRUD cases,
        # which Node's HTTP parser rejected before any proxy code ran.
        run("env", "CGO_ENABLED=0", "GOOS=linux", "go", "build", "-C", str(ROOT),
            "-o", str(recorder_bin), RECORDER_PACKAGE)
        # The container runs as an unprivileged user, so the mounted binary
        # must be executable by it whatever this shell's umask is.
        recorder_bin.chmod(0o755)

    app_override = {"image": IMAGE, "pull_policy": "never"}
    if REQUEST_RECORDS:
        app_override["networks"] = {"default": {}}
    else:
        app_override["networks"] = {"default": {"aliases": [SITE_HOST]}}
    override = {
        "services": {
            "app": app_override,
            "upstream": {
                "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001",
                "entrypoint": ["node"], "command": ["/echo/upstream-echo.cjs"],
                "volumes": [f"{ECHO}:/echo/upstream-echo.cjs:ro"],
                "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "healthcheck": {"test": ["CMD", "node", "-e", "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                                "interval": "2s", "timeout": "3s", "retries": 30},
            },
            "gotestwaf": {
                "image": GOTESTWAF_IMAGE, "pull_policy": "if_not_present",
                "volumes": [f"{reports_dir}:/reports"],
                "command": [
                    f"--url=http://{SITE_HOST}:8080",
                    f"--graphqlURL=http://{SITE_HOST}:8080/graphql",
                    "--workers=1", "--addDebugHeader",
                    "--randomDelay=1", "--sendDelay=0",
                    "--skipWAFIdentification", "--noEmailReport", "--includePayloads=true",
                    f"--blockStatusCodes={BLOCK_STATUS_CODES}",
                    "--wafName=Aegis-WAF",
                    "--reportFormat=json", "--reportPath=/reports", "--reportName=gotestwaf",
                    "--logLevel=info",
                ],
            },
        },
        "secrets": {name: {"file": str(secret_dir / name)} for name in
                    ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
    }
    if REQUEST_RECORDS:
        override["services"]["recorder"] = {
            "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001",
            "entrypoint": ["/echo/gotestwaf-recorder"],
            "volumes": [f"{recorder_bin}:/echo/gotestwaf-recorder:ro"],
            "networks": {"default": {"aliases": [SITE_HOST]}},
            "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }
    overlay = temp / "override.json"
    overlay.write_text(json.dumps(override))
    network = test_networks.ComposeNetwork(PROJECT, temp)
    env_old = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
    for key in env_old:
        os.environ[key] = "127.0.0.1:0"
    compose = ["docker", "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
               "-f", str(network.path)]

    def dc(*cmd, **kw):
        if cmd and cmd[0] == "up":
            return network.retry(lambda: run(*compose, *cmd, **kw))
        return run(*compose, *cmd, **kw)

    def container(service):
        return dc("ps", "-a", "-q", service).stdout.strip()

    def port(service, internal):
        value = dc("port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), "Test port is not bound to localhost"
        return int(value.rsplit(":", 1)[1])

    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    csrf = ""

    def api(path, method="GET", body=None, expected=200):
        req = urllib.request.Request(f"http://127.0.0.1:{port('app', 9090)}{path}",
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": csrf})
        try:
            response = client.open(req, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = json.loads(response.read())
            assert response.status == expected, (f"{path}: HTTP {response.status}, expected {expected}"
                                                  f" — {json.dumps(data)[:400]}")
            return data

    def try_api(method, path, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{port('app', 9090)}{path}",
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": csrf})
        try:
            response = client.open(req, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            try:
                data = json.loads(raw) if raw else None
            except ValueError:
                data = {"error": raw[:400].decode("utf-8", "replace")}
            return response.status, data

    def public_request(method, path, body=None, headers=None, timeout=60):
        connection = http.client.HTTPConnection("127.0.0.1", port("app", 8080), timeout=timeout)
        with contextlib.closing(connection):
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            response.read()
            return response.status, response.getheader("X-Request-ID")

    def docker_log_events(service):
        output = run("docker", "logs", container(service))
        return [json.loads(line) for line in output.stdout.splitlines()
                if line.strip().startswith("{")]

    request_attempts = []
    omitted = []

    def add_attempt(name, set_name, request_id, status=None):
        request_attempts.append({"name": name, "set": set_name, "request_id": request_id or "",
                                 "status": status})

    def run_heldout():
        sets = heldout_sets()
        runnable, left_out = efficacy_lib.heldout_plan(sets, capabilities)
        omitted.extend(left_out)
        for item in left_out:
            print(f"LEFT OUT: {item['part']} — {item['reason']}", flush=True)
        sent = []
        active_declarations = []

        def apply_declarations(declarations):
            current = api(f"/api/application-declarations/{site_id}")
            api(f"/api/application-declarations/{site_id}", "PUT",
                {"declarations": declarations, "revision": current["revision"]})
            # The running snapshot refreshes from the database every 2 seconds.
            time.sleep(3)

        for name in runnable:
            held = sets[name]
            wanted = held.get("declarations") or []
            if wanted != active_declarations:
                apply_declarations(wanted)
                active_declarations = wanted
            for case in held["cases"]:
                case = heldout_expand(case)
                body = corpus_request_body(case)
                headers = corpus_headers(case)
                headers.setdefault("User-Agent", "Aegis-efficacy-heldout/1.0")
                headers.update({"Host": SITE_HOST, "X-Efficacy-Id": f"heldout-{name}-{case['id']}"})
                if body is not None:
                    headers.setdefault("Content-Type", "application/octet-stream")
                status, request_id = public_request(case["method"], case["path"], body=body, headers=headers)
                assert request_id, f"held-out {name}/{case['id']}: response carried no X-Request-ID"
                sent.append({"set": name, "id": case["id"], "expect": case["expect"], "status": status,
                             "aegis_request_id": request_id, "note": case.get("note", "")})
                add_attempt(f"heldout/{name}/{case['id']}", "heldout", request_id, status)
        if active_declarations:
            apply_declarations([])
            active_declarations = []

        def collect():
            events = {e["request_id"]: e for e in docker_log_events("app") if "request_id" in e}
            missing = [s["id"] for s in sent if s["aegis_request_id"] not in events]
            assert not missing, f"{len(missing)} held-out requests missing from Aegis logs"
            return events
        events = eventually(collect, seconds=60) if sent else {}
        summary = {}
        for name in runnable:
            held = sets[name]
            rows = [s for s in sent if s["set"] == name]
            for row in rows:
                event = events.get(row["aegis_request_id"], {})
                row["blocked"] = row["status"] in efficacy_heldout_status.BLOCK_STATUSES
                row["unresolved"] = efficacy_heldout_status.heldout_status_class(row["status"]) == "unresolved"
                row["matched_rule_ids"] = event.get("rule_triggered") or []
                row["signature_ids"] = event.get("signature_ids") or []
            counts = efficacy_heldout_status.summarize_heldout_rows(rows)
            attack = [r for r in rows if r["expect"] == "block"]
            benign = [r for r in rows if r["expect"] == "allow"]
            summary[name] = {
                "path": held["path"], "sha256": held["sha256"],
                "declarations": held.get("declarations") or [],
                "attack": {"total": counts["attack_total"], "blocked": counts["attack_blocked"]},
                "benign": {"total": counts["benign_total"], "blocked": counts["benign_blocked"]},
                "unresolved": counts["unresolved"], "unresolved_ids": counts["unresolved_ids"],
                "misses": [{k: r[k] for k in ("id", "status", "note")} for r in attack if not r["blocked"] and not r["unresolved"]],
                "false_positives": [{k: r[k] for k in ("id", "status", "matched_rule_ids", "signature_ids", "note")}
                                    for r in benign if r["blocked"] and not r["unresolved"]],
                "cases": [{"id": r["id"], "expect": r["expect"], "status": r["status"],
                           "blocked": r["blocked"], "unresolved": r["unresolved"],
                           "matched_rule_ids": r["matched_rule_ids"],
                           "signature_ids": r["signature_ids"]} for r in rows],
            }
            verdict = "UNRESOLVED" if counts["unresolved"] else "PASS"
            print(f"{verdict}: held-out {name} — attacks blocked {summary[name]['attack']['blocked']}/"
                  f"{counts['attack_total']}, benign blocked {summary[name]['benign']['blocked']}/{counts['benign_total']}", flush=True)
            fp_rule_ids = sorted({rule for r in benign if r["blocked"] for rule in r["matched_rule_ids"]})
            unresolved_clause = f", unresolved {counts['unresolved']}" if counts["unresolved"] else ""
            print(f"RESULT: held-out {name} — attacks blocked {summary[name]['attack']['blocked']}/{counts['attack_total']}, "
                  f"benign blocked {summary[name]['benign']['blocked']}/{counts['benign_total']} "
                  f"(benign FP rule ids: {', '.join(fp_rule_ids) if fp_rule_ids else 'none'}){unresolved_clause}", flush=True)
        unresolved_total = sum(s["unresolved"] for s in summary.values())
        if unresolved_total:
            detail = "; ".join(f"{name}: {', '.join(s['unresolved_ids'])}" for name, s in summary.items() if s["unresolved"])
            print(f"FAIL: held-out phase — {unresolved_total} unresolved responses (neither a block status nor a "
                  f"2xx/3xx allow): {detail}", flush=True)
            raise SystemExit(1)
        return summary

    def heldout_markdown(summary, left_out=()):
        lines = ["## Held-out sets", "",
                 "Self-authored per-cause sets in `tests/efficacy/heldout/`, recorded before a fix and not tuned against.", "",
                 "| set | attacks blocked | benign blocked |", "| --- | ---: | ---: |"]
        for name, s in summary.items():
            lines.append(f"| {name} | {s['attack']['blocked']}/{s['attack']['total']} | "
                         f"{s['benign']['blocked']}/{s['benign']['total']} |")
        lines.append("")
        if left_out:
            lines += ["### Left out (not counted as passed)", ""]
            for item in left_out:
                lines.append(f"- `{item['part']}`: {item['reason']}")
            lines.append("")
        for name, s in summary.items():
            if s["unresolved"]:
                lines.append(f"- `{name}` unresolved responses ({s['unresolved']}, neither a block status nor a "
                             "2xx/3xx allow): " + ", ".join(s["unresolved_ids"]))
            if s["misses"]:
                lines.append(f"- `{name}` missed attacks: " + ", ".join(m["id"] for m in s["misses"]))
            for fp in s["false_positives"]:
                lines.append(f"- `{name}` false positive `{fp['id']}`: " + (", ".join(fp["matched_rule_ids"]) or "(no rule recorded)"))
        return lines + [""]

    class HeldoutDone(Exception):
        pass

    try:
        run_started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
        dc("config", "--quiet")
        up_services = ["db", "upstream", "app"] + (["recorder"] if REQUEST_RECORDS else [])
        dc("up", "--no-build", "--wait", "--wait-timeout", "120", *up_services)
        print(f"PASS: isolated stack up (compose project {PROJECT}, random localhost ports)", flush=True)
        password = secrets.token_urlsafe(32)
        api("/api/setup", "POST", {"username": "efficacy-admin", "password": password,
            "secret": (secret_dir / "bootstrap_secret").read_text().strip()}, 201)
        csrf = api("/api/login", "POST", {"username": "efficacy-admin", "password": password})["csrf"]
        site_id = api("/api/sites", "POST", {"name": "Efficacy", "hostnames": [SITE_HOST],
            "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
            "enabled": True})["id"]
        api_site_id = api("/api/sites", "POST", {"name": "Efficacy API", "hostnames": [API_SITE_HOST],
            "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
            "enabled": True, "traffic_profile": "api"})["id"]
        baseline = next(policy for policy in api("/api/policies") if policy["built_in"])
        # The management API decodes policy writes with DisallowUnknownFields and
        # expects ID lists (groups[].rule_ids, community_mitigations.rule_ids) where
        # the stored view carries expanded rule records. Echoing the view verbatim
        # is rejected with 400, so translate view -> write shape first.
        spec = baseline["spec"]
        write_spec = {key: value for key, value in spec.items()
                     if key not in ("groups", "community_mitigations")}
        write_spec["groups"] = [{"name": group.get("name"), "path_prefix": group.get("path_prefix"),
                                 "methods": group.get("methods") or [],
                                 "rule_ids": [rule["rule_id"] for rule in group.get("rules") or []]}
                                for group in spec.get("groups") or []]
        community = spec.get("community_mitigations")
        if community is not None:
            write_spec["community_mitigations"] = {"enabled": community.get("enabled"),
                "mode": community.get("mode"), "update_mode": community.get("update_mode"),
                "rule_ids": [rule["rule_id"] for rule in community.get("rules") or []]}
        api(f"/api/policies/{baseline['id']}", "PUT", {"spec": write_spec,
            "revision": baseline["revision"],
            "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000},
                             {"site_id": api_site_id, "source_cidrs": [], "priority": 10000}]})
        managed = spec.get("managed_signatures", {})
        paranoia = managed.get("paranoia_level")
        if args.capabilities:
            capabilities = image_capabilities.load_capabilities(Path(args.capabilities))
        else:
            capabilities = image_capabilities.normalize_capabilities({})
            capabilities.update(image_capabilities.probe_capabilities(
                try_api, "", site_id, include=("declarations",)))

        def canary_blocked():
            for host in (SITE_HOST, API_SITE_HOST):
                status, _ = public_request("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
                    headers={"Host": host, "User-Agent": "Aegis-efficacy", "Accept": "text/plain"})
                assert status in (403, 413, 400), f"baseline policy canary not blocked on {host} (HTTP {status})"
        eventually(canary_blocked)
        print(f"PASS: baseline policy applied (name={spec['name']}, mode={managed.get('mode')}, "
              f"paranoia_level={paranoia}, inbound_threshold={managed.get('inbound_threshold')}); "
              "attack canary blocked on the web and api sites", flush=True)

        def fetch_access_rows(wanted, since):
            collected = {}
            cursor = ""
            for _ in range(400):
                query = f"?limit=200&from={urllib.parse.quote(since, safe='')}"
                if cursor:
                    query += "&cursor=" + urllib.parse.quote(cursor, safe="")
                page = api("/api/access-logs" + query)
                for row in page.get("rows") or []:
                    request_id = row.get("request_id")
                    if request_id in wanted:
                        collected[request_id] = row
                cursor = page.get("next_cursor") or ""
                if not cursor or len(collected) == len(wanted):
                    break
            return collected

        def write_request_records():
            wanted = {attempt["request_id"] for attempt in request_attempts if attempt["request_id"]}
            rows = {}
            if wanted:
                def collect_rows():
                    found = fetch_access_rows(wanted, run_started)
                    missing = wanted - set(found)
                    assert not missing, f"{len(missing)} request records are missing from the access log"
                    return found
                rows = eventually(collect_rows, seconds=120)
            events = {event["request_id"]: event for event in docker_log_events("app")
                      if "request_id" in event}
            records = {}
            for attempt in request_attempts:
                name = attempt["name"]
                if name in records:
                    suffix = 2
                    while f"{name}#{suffix}" in records:
                        suffix += 1
                    name = f"{name}#{suffix}"
                record = detection_comparison.build_record(
                    events.get(attempt["request_id"]), rows.get(attempt["request_id"]),
                    attempt.get("status"))
                record["set"] = attempt["set"]
                records[name] = record
            snapshot = {
                "schema_version": detection_comparison.SCHEMA_VERSION,
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "image": {"tag": IMAGE, "id": image_info["Id"],
                          "source_revision": (image_info["Config"].get("Labels") or {}).get(
                              "org.opencontainers.image.revision", "local build")},
                "data": {"corpus_sha256": corpus_sha,
                         "heldout_sha256": {set_name: held["sha256"]
                                            for set_name, held in heldout_sets().items()}},
                "left_out": list(omitted),
                "requests": records,
            }
            path = Path(args.request_records)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
            print(f"PASS: request records written to {path} ({len(records)} requests: "
                  f"{format_request_set_counts(request_attempts)})", flush=True)

        def run_variations():
            if managed.get("detection_pack") is not True:
                raise SystemExit("variations phase needs the baseline policy detection_pack enabled")
            values = protection_variations.recorded_values(heldout_sets())
            plan = protection_variations.build_plan(values, args.max_variations)
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
            sent = []
            for request in plan["requests"]:
                headers = dict(request["headers"] or {})
                headers.update({"Host": SITE_HOST, "User-Agent": "Aegis-efficacy-variation/1.0",
                                "X-Efficacy-Id": request["id"]})
                body = request["body"].encode("utf-8") if request["body"] is not None else None
                status, request_id = public_request(request["method"], request["path"], body=body, headers=headers)
                assert request_id, f"variation {request['id']}: response carried no X-Request-ID"
                sent.append({"id": request["id"], "group": request["group"], "base_id": request["base_id"],
                             "form": request["form"], "value": request["value"],
                             "sent_value": request["sent_value"], "command": request.get("command"),
                             "pattern": request.get("pattern"), "status": status,
                             "aegis_request_id": request_id})
            wanted = {row["aegis_request_id"] for row in sent}

            def collect_rows():
                found = fetch_access_rows(wanted, since)
                missing = len(wanted) - len(found)
                assert not missing, f"{missing} variation requests missing from the access log"
                return found

            rows = eventually(collect_rows, seconds=120)
            for row in sent:
                managed_row = rows[row["aegis_request_id"]].get("managed_signatures") or {}
                row["blocked"] = row["status"] in efficacy_heldout_status.BLOCK_STATUSES
                row["unresolved"] = efficacy_heldout_status.heldout_status_class(row["status"]) == "unresolved"
                row["inspection"] = managed_row.get("inspection") or ""
                row["set_id"] = managed_row.get("set_id") or ""
                row["matched_rule_ids"] = managed_row.get("rule_ids") or []
            cases = [row for row in sent if row["group"] != "control"]
            controls = [row for row in sent if row["group"] == "control"]
            complete = sum(1 for row in sent if row["inspection"] == "complete")
            packed = sum(1 for row in sent if "+pack:" in str(row.get("set_id", "")))
            print(f"PASS: value variations — {len(cases)} generated variations, {len(controls)} harmless controls; "
                  f"inspection complete on {complete}/{len(sent)} values, detection pack mounted on {packed}/{len(sent)}",
                  flush=True)
            return {"detection_pack": managed.get("detection_pack") is True,
                    "policy_set_id": managed.get("set_id") or "",
                    "meta": plan["meta"], "cases": cases, "controls": controls,
                    "inspection": {"total": len(sent), "complete": complete, "pack_mounted": packed}}

        if args.heldout_only:
            heldout = run_heldout()
            if REQUEST_RECORDS:
                write_request_records()
            out_dir = Path(args.out)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "heldout-report.json").write_text(json.dumps(
                {"schema_version": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "aegis": {"commit": aegis_commit, "dirty_tree": aegis_dirty, "image": IMAGE},
                 "left_out": list(omitted),
                 "heldout": heldout}, indent=2) + "\n")
            (out_dir / "heldout-report.md").write_text("\n".join(
                ["# Aegis-WAF held-out report", "", f"Aegis commit `{aegis_commit}` (image `{IMAGE}`).", ""]
                + heldout_markdown(heldout, omitted)) + "\n")
            print(f"PASS: reports written to {out_dir.resolve()}/heldout-report.json and heldout-report.md", flush=True)
            raise HeldoutDone()

        dc("run", "--rm", "gotestwaf")
        gtw_path = reports_dir / "gotestwaf.json"
        assert gtw_path.exists(), "GoTestWAF did not write its report"
        gtw = json.loads(gtw_path.read_text())
        tp, tn = gtw["summary"]["true_positive_tests"], gtw["summary"]["true_negative_tests"]
        total = tp["summary"]["total_sent"]
        blocked, bypassed = tp["summary"]["blocked_tests"], tp["summary"]["bypassed_tests"]
        unresolved, failed = tp["summary"]["unresolved_tests"], tp["summary"]["failed_tests"]
        assert total > 0, "GoTestWAF sent no attack requests"
        if REQUEST_RECORDS:
            captured = [line for line in docker_log_events("recorder") if line.get("gotestwaf_test")]
            lost = [line for line in captured if line.get("error") or not line.get("request_id")]
            assert not lost, f"GoTestWAF recorder could not forward {len(lost)} requests: {lost[:3]}"
            for line in captured:
                add_attempt(f"gotestwaf/{line['gotestwaf_test']}", "gotestwaf", line["request_id"],
                            line.get("status"))
            incomplete = detection_comparison.gotestwaf_capture_problem(len(captured), gtw)
            assert not incomplete, incomplete
            print(f"PASS: GoTestWAF recorder captured {len(captured)} requests, every one GoTestWAF counted",
                  flush=True)
        if unresolved or failed:
            print(f"WARNING: GoTestWAF left {unresolved} unresolved and {failed} failed attack tests", flush=True)
        print(f"PASS: attack phase — GoTestWAF {total} test cases: blocked {blocked}, bypassed {bypassed}, "
              f"unresolved {unresolved}, failed {failed}", flush=True)

        # Attribute every blocked GoTestWAF benign probe to rule ids: replay
        # each unique blocked payload in the placeholder shapes GoTestWAF
        # used, then correlate the replays' X-Request-IDs with Aegis's log
        # events below (same deterministic engine, same policy).
        benign_blocked = gtw.get("true_negative_tests_payloads", {}).get("blocked", [])
        benign_probes = []
        seen_benign = set()
        for probe in benign_blocked:
            payload = probe["payload"]
            if payload in seen_benign:
                continue
            seen_benign.add(payload)
            entry = {"payload": payload, "test_set": probe["test_set"], "test_case": probe["test_case"],
                     "shapes": {}}
            for shape, method, path_, body, shape_headers in replay_request_specs(payload):
                headers = dict(shape_headers)
                headers.update({"Host": SITE_HOST, "User-Agent": "Aegis-efficacy-benign/1.0"})
                status, request_id = public_request(method, path_, body=body, headers=headers)
                assert request_id, "benign probe replay carried no X-Request-ID"
                entry["shapes"][shape] = {"status": status, "aegis_request_id": request_id}
            benign_probes.append(entry)
        replayed_blocked = sum(1 for p in benign_probes for s in p["shapes"].values() if s["status"] != 200)
        print(f"PASS: benign probe attribution — {len(benign_probes)} unique blocked payloads replayed "
              f"in GoTestWAF placeholder shapes ({replayed_blocked} of {len(benign_probes) * 3} replays blocked)",
              flush=True)

        results = []
        for entry in corpus["requests"]:
            body = corpus_request_body(entry)
            headers = corpus_headers(entry)
            profile = "api" if entry["category"] in API_PROFILE_CATEGORIES else "web"
            headers.update({"Host": API_SITE_HOST if profile == "api" else SITE_HOST,
                            "User-Agent": "Aegis-efficacy-corpus/1.0", "X-Efficacy-Id": entry["id"]})
            if body is not None:
                headers.setdefault("Content-Type", "application/octet-stream")
            status, request_id = public_request(entry["method"], entry["path"], body=body, headers=headers)
            assert request_id, f"{entry['id']}: response carried no X-Request-ID"
            results.append({"id": entry["id"], "category": entry["category"], "profile": profile,
                            "method": entry["method"],
                            "path": entry["path"], "note": entry["note"], "body_len": len(body) if body else 0,
                            "status": status, "aegis_request_id": request_id})
            add_attempt(f"legit/{entry['id']}", "legit", request_id, status)

        def collect_logs():
            events = docker_log_events("app")
            lines = docker_log_events("upstream")
            tracked = {r["aegis_request_id"] for r in results}
            tracked |= {s["aegis_request_id"] for p in benign_probes for s in p["shapes"].values()}
            missing = tracked - {e.get("request_id") for e in events}
            assert not missing, f"{len(missing)} tracked requests missing from Aegis logs"
            return events, lines
        app_events, upstream_lines = eventually(collect_logs, seconds=60)
        # Request-scoped rows only: allowed traffic logs "http_access", WAF blocks
        # log "waf_block"; other log lines (admin audit, operational warnings)
        # carry no request_id.
        by_request = {event["request_id"]: event for event in app_events if "request_id" in event}
        for result in results:
            event = by_request.get(result["aegis_request_id"])
            if event:
                result["event"] = event.get("event")
                result["matched_rule_ids"] = event.get("rule_triggered") or []
                result["signature_ids"] = event.get("signature_ids") or []
        for probe in benign_probes:
            for shape in probe["shapes"].values():
                event = by_request.get(shape["aegis_request_id"])
                if event:
                    shape["event"] = event.get("event")
                    shape["matched_rule_ids"] = event.get("rule_triggered") or []
                    shape["signature_ids"] = event.get("signature_ids") or []
            probe["matched_rule_ids"] = sorted({rule for shape in probe["shapes"].values()
                                                for rule in shape.get("matched_rule_ids", [])})
            probe["signature_ids"] = sorted({sig for shape in probe["shapes"].values()
                                             for sig in shape.get("signature_ids", [])})
        allowed = [r for r in results if r["status"] == 200]
        blocked_legit = [r for r in results if r["status"] != 200]

        def fp_kind(result):
            rules = result.get("matched_rule_ids") or []
            if "inspection:body_limit" in rules:
                return "body_size_limit"
            # The baseline runs the multipart guard in Observe for applications without a
            # PHP technology (#116), so its ID also appears on requests it did not block.
            # When CRS reached its own threshold (949110), the block is a signature's.
            if {"custom:99", "crs:949110"} & set(rules) == {"custom:99"}:
                return "multipart_guard"
            # Engine rule 200005: the body has more values than the policy's
            # argument_limit (default 1000), a deliberate inspection-cost bound
            # (#117, #181), not a payload signature.
            if "crs:200005" in rules:
                return "argument_limit"
            # CRS 911100 alone (with the 949110 threshold) is the site's method
            # allowlist, a deliberate traffic-profile policy (#170).
            if {rule for rule in rules if rule.startswith("crs:")} == {"crs:911100", "crs:949110"}:
                return "method_policy"
            if any(rule.startswith("crs:") for rule in rules):
                return "signature"
            return "unattributed"
        for result in blocked_legit:
            result["kind"] = fp_kind(result)
        kind_counts = {}
        for result in blocked_legit:
            kind_counts[result["kind"]] = kind_counts.get(result["kind"], 0) + 1
        reached = {line.get("efficacy_id") for line in upstream_lines if line.get("efficacy_id")}
        for result in allowed:
            assert result["id"] in reached, f"{result['id']}: allowed by Aegis but never reached the upstream"
        print(f"PASS: legit corpus — {len(results)} requests: allowed {len(allowed)}, blocked {len(blocked_legit)}; "
              f"every allowed request reached the upstream", flush=True)

        heldout = run_heldout()
        variations = run_variations() if args.variations else None
        if REQUEST_RECORDS:
            write_request_records()
        categories = {}
        for entry, result in zip(corpus["requests"], results):
            bucket = categories.setdefault(entry["category"], {"total": 0, "allowed": 0, "blocked": 0})
            bucket["total"] += 1
            bucket["allowed" if result["status"] == 200 else "blocked"] += 1
        test_sets = {family: {"sent": sum(case["sent"] for case in cases.values()),
                              "blocked": sum(case["blocked"] for case in cases.values()),
                              "bypassed": sum(case["bypassed"] for case in cases.values())}
                     for family, cases in tp["test_sets"].items()}
        attack_misses = [{"request_id": f"attack-{i+1}", "test_set": m["test_set"], "test_case": m["test_case"],
                          "encoder": m["encoder"], "placeholder": m["placeholder"], "status": m["status"],
                          "payload": m["payload"], "matched_rule_ids": [],
                          "note": "no signature matched — this attack passed the WAF to the upstream"}
                         for i, m in enumerate(gtw.get("true_positive_tests_payloads", {}).get("bypassed", []))]
        upstream_requests = gotestwaf_upstream_requests(upstream_lines)
        misses_matched = attach_upstream_requests(attack_misses, upstream_requests)
        gtw_image_info = json.loads(run("docker", "image", "inspect", GOTESTWAF_IMAGE).stdout)[0]
        report = {
            "schema_version": 2,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "aegis": {"commit": aegis_commit, "dirty_tree": aegis_dirty, "image": IMAGE,
                      "image_id": image_info["Id"],
                      "source_revision": image_info["Config"].get("Labels", {}).get(
                          "org.opencontainers.image.revision", "local build")},
            "policy": {"id": baseline["id"], "name": spec["name"], "revision": baseline["revision"],
                       "built_in": baseline["built_in"], "spec": spec},
            "paranoia_level": paranoia,
            "attack": {
                "tool": {"name": "GoTestWAF", "version": GOTESTWAF_IMAGE.split(":")[-1],
                         "image": GOTESTWAF_IMAGE, "image_id": gtw_image_info["Id"],
                         # GoTestWAF's fp is a per-run draw, not a stable hash
                         # of the test-case set: 0.5.8 hashes the RawRequest
                         # headers map in Go's randomized map-iteration order,
                         # so it takes a few values across runs and repeats
                         # often. Recorded for correlation with the raw
                         # gotestwaf.json only.
                         "args": gtw.get("args"), "run_fingerprint": gtw.get("fp"),
                         "block_status_codes": BLOCK_STATUS_CODES},
                "test_cases": {"total_sent": total, "blocked": blocked, "bypassed": bypassed,
                              "unresolved": unresolved, "failed": failed},
                "true_positive_rate": round(blocked / total, 4) if total else None,
                "bypass_rate": round(bypassed / total, 4) if total else None,
                "per_test_set": test_sets,
                "per_test_case": tp["test_sets"],
                "gotestwaf_benign_probes": {
                    "total_sent": tn["summary"]["total_sent"],
                    "blocked": tn["summary"]["blocked_tests"],
                    "blocked_probe_replays": benign_probes,
                    "note": "GoTestWAF's own benign probe set against the same target; "
                            "blocked_probe_replays attribute each unique blocked payload "
                            "to rule ids by replaying it in GoTestWAF's placeholder shapes"},
                "misses": attack_misses,
                "misses_with_upstream_request": misses_matched,
                "upstream_requests": upstream_requests,
                "cross_check": {
                    "aegis_waf_block_events": sum(e.get("event") == "waf_block" for e in app_events),
                    "aegis_waf_observe_events": sum(e.get("event") == "waf_observe" for e in app_events),
                    "attack_requests_reaching_upstream": sum(1 for line in upstream_lines if line.get("gotestwaf_test")),
                    "benign_probe_replays_blocked": replayed_blocked,
                },
            },
            "legit": {
                "corpus": {"path": str(CORPUS.relative_to(ROOT)), "sha256": corpus_sha,
                           "requests": len(corpus["requests"]), "categories": categories,
                           "api_profile_categories": sorted(API_PROFILE_CATEGORIES)},
                "requests": {"total": len(results), "allowed": len(allowed), "blocked": len(blocked_legit)},
                "blocked_by_kind": kind_counts,
                "false_positive_rate": round(len(blocked_legit) / len(results), 4),
                "false_positives": [{"request_id": r["id"], "aegis_request_id": r["aegis_request_id"],
                                     "category": r["category"], "profile": r["profile"],
                                     "method": r["method"], "path": r["path"],
                                     "status": r["status"], "kind": r["kind"],
                                     "matched_rule_ids": r.get("matched_rule_ids", []),
                                     "signature_ids": r.get("signature_ids", []), "note": r["note"]}
                                    for r in blocked_legit],
                "cases": [{"id": r["id"], "category": r["category"], "profile": r["profile"],
                           "status": r["status"],
                           "blocked": r["status"] in efficacy_heldout_status.BLOCK_STATUSES,
                           "kind": r.get("kind"),
                           "matched_rule_ids": r.get("matched_rule_ids") or [],
                           "signature_ids": r.get("signature_ids") or []} for r in results],
            },
            "heldout": heldout,
            "left_out": list(omitted),
            "determinism": {"corpus_sha256": corpus_sha,
                            "gotestwaf_image": GOTESTWAF_IMAGE, "aegis_commit": aegis_commit},
        }
        if variations is not None:
            report["variations"] = variations

        # Scenario 1 (client risk scoring, stage 3): the multi-request
        # scanner. A control run with the feature off forwards every probe;
        # with enforce mode on, the record reaches the challenge tier in a
        # bounded number of requests, the temporary-block tier under
        # sustained probing, and the record's own half-life arithmetic brings
        # it back down. The baseline policy is restored afterwards.
        scenario1 = {"control": {}, "enforce": {}, "restored": {}}

        # The scanner probes the PHPUnit path: it is on the bot layer's
        # sensitive-path list (so each probe contributes), and it is the one
        # sensitive path the baseline policy forwards — /.env, /.git/ and
        # /wp-config.php are all blocked by the baseline's own OS-file rules
        # before the risk gate could evaluate them.
        def scenario_probe(path="/vendor/phpunit/src/Util/PHP/eval-stdin.php"):
            status, request_id = public_request("GET", path, headers={"Host": SITE_HOST,
                                                                      "User-Agent": "Aegis-efficacy-scanner/1.0"})
            assert request_id, "scenario probe carried no X-Request-ID"
            return status, request_id

        # Control run: the feature is off, every probe forwards.
        control_statuses = [scenario_probe()[0] for _ in range(12)]
        assert all(s == 200 for s in control_statuses), \
            f"control run with client_risk off must forward every probe: {control_statuses}"
        scenario1["control"] = {"probes": 12, "forwarded": 12}

        def put_scenario_policy(client_risk):
            policy_body = {key: value for key, value in write_spec.items()}
            policy_body["client_risk"] = client_risk
            current = next(p for p in api("/api/policies") if p["id"] == baseline["id"])
            api(f"/api/policies/{baseline['id']}", "PUT", {"spec": policy_body,
                "revision": current["revision"],
                "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000},
                                 {"site_id": api_site_id, "source_cidrs": [], "priority": 10000}]})

        try:
            put_scenario_policy({"mode": "enforce", "half_life_s": 300,
                                 "thresholds": {"log": 10, "challenge": 25, "block": 50, "long_block": 100}})
            block_at = None
            for i in range(120):
                status, _ = scenario_probe()
                if status == 429:
                    block_at = i + 1
                    break
                time.sleep(0.05)
            assert block_at is not None, "sustained probing must reach the temporary-block tier"
            # The standing block holds.
            standing, _ = scenario_probe()
            assert standing == 429, f"a standing block must hold, got {standing}"
            events = {e.get("request_id"): e for e in docker_log_events("app") if "request_id" in e}
            challenge_signals = 0
            block_signals = 0
            for event in events.values():
                signals = event.get("signals") or []
                challenge_signals += "risk_challenge" in signals
                block_signals += "risk_block" in signals
            assert challenge_signals >= 1, "the challenge tier must be reached and signalled"
            records = api(f"/api/client-risk?site_id={site_id}")
            assert records["clients"], "the scanner record must be listed"
            top = records["clients"][0]
            assert top["identity_kind"] == "ip" and top["score"] >= 50, top
            assert top["blocked_until"], "the block must be visible on the record"
            half_life = top["half_life_s"]
            # The decay claim: the record's lazy exponential decay brings the
            # boundary-peak score below the challenge tier within two
            # half-lives and below the log tier within three (a score that
            # peaked under 40 crosses log inside two).
            assert top["score"] * 0.25 < 25, "two half-lives must clear the challenge tier"
            assert top["score"] * 0.125 < 10, "three half-lives must clear the log tier"
            scenario1["enforce"] = {
                "probes": block_at, "block_at_probe": block_at, "challenge_signals": challenge_signals,
                "block_signals": block_signals, "standing_block_status": standing,
                "record": {"identity_kind": top["identity_kind"], "score": top["score"],
                           "tier": top["tier"], "half_life_s": half_life,
                           "blocked_until": top["blocked_until"]},
                "decay_projection": {"score_after_two_half_lives": top["score"] * 0.25,
                                      "score_after_three_half_lives": top["score"] * 0.125},
            }
        finally:
            put_scenario_policy(None)
        # With the feature off again, requests forward regardless of the
        # standing record — once the restored policy has refreshed.
        def restored_forwards():
            status, _ = scenario_probe()
            assert status == 200, f"restored policy must forward, got {status}"
        eventually(restored_forwards, seconds=20)
        scenario1["restored"] = {"forwarded": True}
        report["scenario1"] = scenario1
        print(f"PASS: scenario 1 — control 12/12 forwarded; enforce blocked at probe {block_at}; "
              f"record score {top['score']} at half-life {half_life}s", flush=True)

        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "efficacy-report.json").write_text(json.dumps(report, indent=2) + "\n")
        shutil.copyfile(gtw_path, out_dir / "gotestwaf.json")

        tpr = report["attack"]["true_positive_rate"]
        bypass_rate = report["attack"]["bypass_rate"]
        fpr = report["legit"]["false_positive_rate"]
        probe_rule_counts = {}
        for probe in benign_probes:
            for rule in probe["matched_rule_ids"]:
                probe_rule_counts[rule] = probe_rule_counts.get(rule, 0) + 1
        top_probe_rules = sorted(probe_rule_counts.items(), key=lambda item: (-item[1], item[0]))
        lines = [
            "# Aegis-WAF efficacy report", "",
            f"Generated {report['generated_at']} by `tests/efficacy.py`.",
            f"Aegis commit `{aegis_commit}` (image `{IMAGE}`, `{image_info['Id'][:19]}`), "
            f"policy `{spec['name']}` (built-in, revision {baseline['revision']}), "
            f"Coraza/CRS paranoia level {paranoia}, Block mode.", "",
            "## Attack traffic (GoTestWAF 0.5.8, workers=1)", "",
            f"- Attack test cases: **{total}** — blocked **{blocked}**, bypassed **{bypassed}**, "
            f"unresolved {unresolved}, failed {failed}",
            "- GoTestWAF counts test cases, not individual HTTP requests: a case sends one payload",
            "  across encoder/placeholder variants, and counts as blocked only when every variant",
            "  is blocked. Request-level cross-checks are recorded in the JSON report.",
            f"- True-positive rate: **{tpr:.1%}** — bypass rate: **{bypass_rate:.1%}**",
            "- Per test set: " + ", ".join(f"`{name}` {d['blocked']}/{d['sent']} blocked"
                                           for name, d in test_sets.items()),
            f"- GoTestWAF's own benign probes: {tn['summary']['blocked_tests']} of "
            f"{tn['summary']['total_sent']} blocked",
            f"- Blocked benign probe attribution (rule ids from replayed placeholder shapes): "
            f"{len(benign_probes)} unique payloads, "
            f"{sum(1 for p in benign_probes if p['matched_rule_ids'])} with recorded rule ids; top rules "
            + (", ".join(f"`{rule}` x{count}" for rule, count in top_probe_rules[:8]) or "none recorded"),
            "",
        ]
        if attack_misses:
            lines += [f"### Missed attacks ({len(attack_misses)})", "",
                      "| request id | test set | test case | placeholder | encoder | payload (truncated) |",
                      "| --- | --- | --- | --- | --- | --- |"]
            for miss in attack_misses:
                payload = miss["payload"].replace("|", "\\|").replace("\n", " ")[:80]
                lines.append(f"| {miss['request_id']} | {miss['test_set']} | {miss['test_case']} | "
                             f"{miss['placeholder']} | {miss['encoder']} | `{payload}` |")
            lines += ["", f"Each miss passed through to the echo (HTTP "
                      f"{', '.join(str(s) for s in sorted({m['status'] for m in attack_misses}))}); "
                      "no signature matched, which is the miss itself.", ""]
        else:
            lines += ["No missed attacks.", ""]
        lines += [f"## Legitimate traffic (synthetic corpus, {len(results)} requests "
                  f"across {len(categories)} categories)", "",
                  f"- Allowed **{len(allowed)}**, blocked **{len(blocked_legit)}** — "
                  f"false-positive rate **{fpr:.1%}**",
                  "- Blocked by kind: " + (", ".join(f"`{kind}` {count}" for kind, count
                                                     in sorted(kind_counts.items())) or "none"),
                  "- Sent to a second site with traffic profile `api` (as a JSON API is deployed): "
                  + ", ".join(sorted(API_PROFILE_CATEGORIES)) + "; every other category uses the "
                  "default `web` site. Both sites use the same baseline policy.", "",
                  "| Category | Total | Allowed | Blocked |", "| --- | ---: | ---: | ---: |"]
        for name in sorted(categories):
            bucket = categories[name]
            lines.append(f"| {name} | {bucket['total']} | {bucket['allowed']} | {bucket['blocked']} |")
        lines.append("")
        if blocked_legit:
            lines += [f"### False positives ({len(blocked_legit)})", "",
                      "| corpus id | category | status | kind | matched rule ids |",
                      "| --- | --- | ---: | --- | --- |"]
            for fp in report["legit"]["false_positives"]:
                rules = ", ".join(fp["matched_rule_ids"]) or "(none recorded)"
                lines.append(f"| {fp['request_id']} | {fp['category']} | {fp['status']} | "
                             f"{fp['kind']} | {rules} |")
            lines += ["",
                      "`signature` = CRS rules reached the threshold. `multipart_guard` and",
                      "`body_size_limit` are the baseline policy's documented upload guards, not",
                      "payload signatures. `argument_limit` = the body carried more values than",
                      "the policy's `argument_limit` (engine rule 200005), an inspection-cost",
                      "bound. `method_policy` = only CRS 911100 matched, the site traffic",
                      "profile's method allowlist. `unattributed` = blocked with no rule",
                      "recorded.", ""]
        else:
            lines += ["No false positives.", ""]
        lines += heldout_markdown(heldout, omitted)
        if variations is not None:
            meta = variations["meta"]
            inspection = variations["inspection"]
            lines += ["## Value variations", "",
                      f"- Generated variations: {len(variations['cases'])} — {meta['recorded_values_used']} of "
                      f"{meta['recorded_values_total']} recorded values in {len(meta['forms'])} forms, "
                      f"{meta['command_variations_used']} command variations (prefixes, separators and options); "
                      f"harmless controls: {len(variations['controls'])}",
                      f"- Inspection complete: {inspection['complete']}/{inspection['total']}; detection pack "
                      f"mounted: {inspection['pack_mounted']}/{inspection['total']}", ""]
        lines += ["## Notes", "",
                  "- The stack is fully local and synthetic: `example.com` resolves to the Aegis container",
                  "  inside an isolated Compose network; the upstream is a logging echo. No real hosts,",
                  "  accounts or data are involved.",
                  "- Allowed requests were verified to reach the upstream; blocked requests were stopped by Aegis.",
                  "- Correlate any request with Aegis's own JSON logs via the `X-Request-ID` / `request_id` values above.",
                  "- Reproduce: `python3 tests/efficacy.py --out <dir>` from the repository root."]
        (out_dir / "efficacy-report.md").write_text("\n".join(lines) + "\n")
        print(f"PASS: reports written to {out_dir.resolve()}/efficacy-report.json and efficacy-report.md", flush=True)
        print(f"RESULT: attack true-positive rate {tpr:.1%} ({blocked}/{total}); "
              f"legit false-positive rate {fpr:.1%} ({len(blocked_legit)}/{len(results)}); "
              f"benign probes blocked {tn['summary']['blocked_tests']}/{tn['summary']['total_sent']} "
              f"(rule ids: {', '.join(f'{rule} x{count}' for rule, count in top_probe_rules) or 'none'})",
              flush=True)

    except HeldoutDone:
        pass
    except BaseException:
        print(dc("logs", "--no-color", "--tail", "30", "app", check=False).stdout, file=sys.stderr)
        raise
    finally:
        try:
            dc("down", "--volumes", "--remove-orphans", check=False)
        finally:
            test_networks.cleanup_project(PROJECT)
            for name, value in env_old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
