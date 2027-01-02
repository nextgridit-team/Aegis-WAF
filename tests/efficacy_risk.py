#!/usr/bin/env python3
"""Client-risk efficacy scenarios (docs/client-risk-scoring.md part 10).

Stage 5 of the risk-scoring design (#212). Two scenarios against the isolated
stack, before/after and control, per the attribution discipline of the main
harness (tests/efficacy.py):

1. Multi-request scanner — one client sends the below-threshold probe corpus
   (scanner paths plus runtime-verified below-threshold rule hits) at request
   cadence. Tier actions are stage 3 (#210), so this stage measures tier
   ASSIGNMENT on the record: the challenge tier within a bounded number of
   requests, the block tier under sustained probing, and the decay back below
   the log tier within two half-lives of stopping (measured from a
   challenge-tier peak, the escape point the design names). The control run
   (feature off, same head) shows no records at all, proving the scores are
   the feature's, not a rules change.

2. Shared-IP benign population — the legit corpus plus the held-out benign
   sets replayed from one source IP with fingerprinting off (worst case: one
   coarse IP record), and separately over HTTPS with fingerprinting on (each
   corpus client a distinct TLS fingerprint) with the bad actor interleaved.
   Measured: per-case false-positive rise (must be zero — same case ids, same
   base-ruleset rule ids, feature on vs off), which identities reach the
   challenge tier, and the NAT separation (the bad actor's fingerprint rises
   while no benign fingerprint does).

Reproduce: python3 tests/efficacy_risk.py --out <dir> from the repo root.
The decay phase waits two half-lives at the policy's floor half-life (300 s);
with the default 1800 s the same law would take an hour, and riskDecay's
exponential is unit-tested, so the floor run is the honest bounded proof.
"""

import argparse
import contextlib
import http.client
import http.cookiejar
import itertools
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import efficacy_heldout_status
from efficacy_lib import (API_PROFILE_CATEGORIES, API_SITE_HOST, ECHO, ROOT, SITE_HOST,
                          aegis_commit, aegis_dirty, corpus, corpus_headers, corpus_request_body,
                          eventually, heldout_expand, heldout_sets, run)
import test_networks

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--image", default="aegis-waf:efficacy", help="Aegis image tag (built from this checkout unless --no-build)")
parser.add_argument("--no-build", action="store_true", help="skip building the image, require --image to exist")
parser.add_argument("--out", default=".", help="directory for risk-efficacy-report.json")
args = parser.parse_args()
IMAGE = args.image
PROJECT = "aegis-risk-" + secrets.token_hex(4)

# The scanner-path probe list: sensitivePathProbe's four prefixes (bot.go),
# each exercised in a couple of realistic shapes. Weight 1 each at defaults.
SCANNER_PATHS = [
    "/.git/config", "/.git/HEAD", "/.env", "/.env.production",
    "/wp-config.php", "/wp-config.php.bak",
    "/vendor/phpunit/src/Framework/TestCase.php", "/vendor/phpunit/LICENSE",
]
# Candidate borderline payloads for the below-threshold probe corpus: mild
# shapes that managed rules may match without crossing the inbound
# threshold. The control phase keeps only the ones verified hit-but-passed.
BORDERLINE_CANDIDATES = [
    {"method": "GET", "path": "/?q=union+select+name", "body": None},
    {"method": "GET", "path": "/?q=%3Cb%3Ebold%3C%2Fb%3E+text", "body": None},
    {"method": "GET", "path": "/?file=docs%2Freadme.md", "body": None},
    {"method": "POST", "path": "/", "body": "search=admin%27--"},
    {"method": "GET", "path": "/?next=page%3Fid%3D7", "body": None},
]

# TLS 1.2 cipher lists the Go server accepts; distinct lists give distinct
# JA4 fingerprints, which is how scenario 2 separates corpus clients.
FINGERPRINT_CIPHERS = [
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "AES128-SHA",
    "AES256-SHA",
]
BENIGN_FINGERPRINTS = 16
# Scanner bursts for the reach phase (weight 1 each: challenge at 25, block
# at 50 with default weights). Both phases stop adaptively: the burst at the
# block tier, the decay client at the challenge tier.
REACH_PROBES = 60
HALF_LIFE_S = 300


def fingerprint_contexts(count):
    """Distinct TLS contexts: single ciphers first, then pairs, then triples."""
    lists = [[c] for c in FINGERPRINT_CIPHERS]
    lists += [list(p) for p in itertools.combinations(FINGERPRINT_CIPHERS, 2)]
    lists += [list(p) for p in itertools.combinations(FINGERPRINT_CIPHERS, 3)]
    contexts = []
    for ciphers in lists[:count]:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(":".join(ciphers))
        contexts.append(context)
    return contexts


def base_rule_ids(rule_ids):
    """The zero-FP-rise rule compares the base ruleset only: the feature's
    own signals (signal:*) are not rules and must not count as a rise."""
    return sorted(rule for rule in rule_ids if ":" in rule and not rule.startswith("signal:"))


report = {"schema_version": 1, "aegis": {"commit": aegis_commit, "dirty_tree": aegis_dirty,
                                         "image": IMAGE},
          "policy": {"mode": "observe", "half_life_s": HALF_LIFE_S,
                     "note": "default weights (rule hit 2, scanner path 1, upstream 4xx 1, "
                             "challenge failure 8, rate denial 1) and default thresholds "
                             "(log 10, challenge 25, block 50, long block 100); half-life at "
                             "the 300 s floor so the two-half-life decay check is bounded"}}

with tempfile.TemporaryDirectory(prefix="aegis-risk-") as temp:
    temp = Path(temp)
    (temp / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", temp / "scripts/bootstrap-secrets.py")
    run(sys.executable, str(temp / "scripts/bootstrap-secrets.py"))
    secret_dir = temp / "secrets"
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {IMAGE}", flush=True)
        run("docker", "build", "-t", IMAGE, str(ROOT))

    override = {
        "services": {
            "app": {"image": IMAGE, "pull_policy": "never",
                    "networks": {"default": {"aliases": [SITE_HOST]}}},
            "upstream": {
                "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001",
                "entrypoint": ["node"], "command": ["/echo/upstream-echo.cjs"],
                "volumes": [f"{ECHO}:/echo/upstream-echo.cjs:ro"],
                "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "healthcheck": {"test": ["CMD", "node", "-e", "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                                "interval": "2s", "timeout": "3s", "retries": 30},
            },
        },
        "secrets": {name: {"file": str(secret_dir / name)} for name in
                    ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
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
    helper_name = None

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

    def public_request(method, path, body=None, headers=None, timeout=60):
        connection = http.client.HTTPConnection("127.0.0.1", port("app", 8080), timeout=timeout)
        with contextlib.closing(connection):
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            response.read()
            return response.status, response.getheader("X-Request-ID")

    class SNIHTTPSConnection(http.client.HTTPSConnection):
        """Connect to the published localhost port but present the site's
        hostname as TLS SNI: the app requires SNI to match the Host header
        (421 otherwise), and the published port is not the hostname."""

        def __init__(self, address, port, sni, context):
            super().__init__(address, port, context=context)
            self._sni = sni

        def connect(self):
            sock = self._create_connection((self.host, self.port), timeout=self.timeout)
            self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)

    def https_request(context, method, path, body=None, headers=None, timeout=60):
        host = (headers or {}).get("Host", SITE_HOST)
        for attempt in (1, 2):
            # One retry: the app refreshes its snapshot on a ticker, and a
            # handshake racing the cert-map swap draws a transient internal
            # error that the next attempt does not.
            try:
                connection = SNIHTTPSConnection("127.0.0.1", port("app", 8443), host, context)
                with contextlib.closing(connection):
                    connection.request(method, path, body=body, headers=headers or {})
                    response = connection.getresponse()
                    response.read()
                    return response.status, response.getheader("X-Request-ID")
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(0.5)

    def docker_log_events(service):
        output = run("docker", "logs", container(service))
        return [json.loads(line) for line in output.stdout.splitlines()
                if line.strip().startswith("{")]

    def risk_records():
        """All client-risk records for both harness sites (records are
        site-scoped: a client behind both hosts has one row per site).
        Follows the listing's cursor until it is exhausted, so a population
        past one page cannot be silently truncated."""
        rows = []
        for site in (site_id, api_site_id):
            cursor = None
            while True:
                query = f"/api/client-risk?site_id={site}&limit=100"
                if cursor is not None:
                    query += f"&cursor={urllib.parse.quote(str(cursor))}"
                data = api(query)
                rows += data["clients"] if isinstance(data, dict) else data
                cursor = data.get("next_cursor") if isinstance(data, dict) else None
                if not cursor:
                    break
        return rows

    def container_request(container_id, method, path, body=None):
        """A request from a container on the compose network: its source IP
        is the container's, distinct from the host gateway. node:22-alpine
        (already pulled for the upstream service) provides busybox wget.
        Returns the HTTP status, or None when the transport itself failed;
        a 4xx from the app is a real response, not a failure (CRS blocks
        some scanner paths at PL1, and a blocked probe still scores)."""
        cmd = ["docker", "exec", container_id, "wget", "-q", "-O", "/dev/null",
               "--header", f"Host: {SITE_HOST}"]
        if body is not None:
            cmd += ["--post-data", body]
        cmd.append(f"http://app:8080{path}")
        result = run(*cmd, check=False)
        status = None
        if result.returncode == 0:
            status = 200
        else:
            # busybox wget prints "server returned error: HTTP/1.1 NNN" when
            # the app answered with a non-2xx; anything else is transport.
            match = re.search(r"HTTP/1\.[01] (\d{3})", result.stderr or "")
            if match:
                status = int(match.group(1))
        if status is None:
            time.sleep(1)
            result = run(*cmd, check=False)
            match = re.search(r"HTTP/1\.[01] (\d{3})", result.stderr or "")
            status = 200 if result.returncode == 0 else (int(match.group(1)) if match else None)
        assert status is not None, (f"container request failed: {path} "
                                    f"(exit {result.returncode}: {(result.stderr or '')[-200:]})")
        return status

    try:
        dc("config", "--quiet")
        dc("up", "--no-build", "--wait", "--wait-timeout", "120", "db", "upstream", "app")
        print(f"PASS: isolated stack up (compose project {PROJECT}, random localhost ports)", flush=True)
        # The second client: a helper container on the compose network with
        # its own IP (node:22-alpine, already present for the upstream).
        helper_name = f"{PROJECT}-client"
        run("docker", "run", "-d", "--name", helper_name, "--label",
            f"com.docker.compose.project={PROJECT}",
            "--network", f"{PROJECT}_default", "node:22-alpine", "sleep", "7200")
        helper_id = run("docker", "inspect", "-f", "{{.Id}}", helper_name).stdout.strip()
        password = secrets.token_urlsafe(32)
        api("/api/setup", "POST", {"username": "risk-admin", "password": password,
            "secret": (secret_dir / "bootstrap_secret").read_text().strip()}, 201)
        csrf = api("/api/login", "POST", {"username": "risk-admin", "password": password})["csrf"]
        site_id = api("/api/sites", "POST", {"name": "Risk", "hostnames": [SITE_HOST],
            "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
            "enabled": True})["id"]
        api_site_id = api("/api/sites", "POST", {"name": "Risk API", "hostnames": [API_SITE_HOST],
            "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
            "enabled": True, "traffic_profile": "api"})["id"]

        baseline = next(policy for policy in api("/api/policies") if policy["built_in"])

        def put_policy(client_risk=None):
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
            if client_risk is not None:
                write_spec["client_risk"] = client_risk
            current = next(policy for policy in api("/api/policies") if policy["built_in"])
            api(f"/api/policies/{current['id']}", "PUT", {"spec": write_spec,
                "revision": current["revision"],
                "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000},
                                 {"site_id": api_site_id, "source_cidrs": [], "priority": 10000}]})
            def canary():
                status, _ = public_request("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E",
                    headers={"Host": SITE_HOST, "User-Agent": "Aegis-risk", "Accept": "text/plain"})
                assert status in (403, 413, 400), f"baseline policy canary not blocked (HTTP {status})"
            eventually(canary)

        def corpus_replay():
            """One pass of the legit corpus plus the held-out benign sets,
            from this host (one source IP). Returns per-case decisions with
            base-ruleset rule ids only (the feature's own signals excluded)."""
            sent = []
            for entry in corpus["requests"]:
                body = corpus_request_body(entry)
                headers = corpus_headers(entry)
                profile = "api" if entry["category"] in API_PROFILE_CATEGORIES else "web"
                headers.update({"Host": API_SITE_HOST if profile == "api" else SITE_HOST,
                                "User-Agent": "Aegis-risk-corpus/1.0", "X-Efficacy-Id": entry["id"]})
                if body is not None:
                    headers.setdefault("Content-Type", "application/octet-stream")
                status, request_id = public_request(entry["method"], entry["path"], body=body, headers=headers)
                assert request_id, f"{entry['id']}: response carried no X-Request-ID"
                sent.append({"id": entry["id"], "status": status, "aegis_request_id": request_id})
            for name, held in heldout_sets().items():
                for case in held["cases"]:
                    if case["expect"] != "allow":
                        continue
                    case = heldout_expand(case)
                    body = corpus_request_body(case)
                    headers = corpus_headers(case)
                    headers.setdefault("User-Agent", "Aegis-risk-heldout/1.0")
                    headers.update({"Host": SITE_HOST, "X-Efficacy-Id": f"heldout-{name}-{case['id']}"})
                    if body is not None:
                        headers.setdefault("Content-Type", "application/octet-stream")
                    status, request_id = public_request(case["method"], case["path"], body=body, headers=headers)
                    assert request_id, f"held-out {name}/{case['id']}: no X-Request-ID"
                    sent.append({"id": f"{name}/{case['id']}", "status": status,
                                 "aegis_request_id": request_id})

            def collect():
                events = {e["request_id"]: e for e in docker_log_events("app") if "request_id" in e}
                missing = [s["id"] for s in sent if s["aegis_request_id"] not in events]
                assert not missing, f"{len(missing)} replayed requests missing from Aegis logs"
                return events
            events = eventually(collect, seconds=120)
            decisions = {}
            unresolved = []
            for row in sent:
                event = events.get(row["aegis_request_id"], {})
                status = row["status"]
                # #330's discipline: classify through the shared module — a
                # response that is neither a block status nor a 2xx/3xx allow
                # is unresolved, so a 5xx from a broken stack fails the run
                # instead of comparing equal between the control and
                # feature-on replays as a silent allow.
                kind = efficacy_heldout_status.heldout_status_class(status)
                if kind == "unresolved":
                    unresolved.append(f"{row['id']}: HTTP {status}")
                decisions[row["id"]] = {"status": status,
                                        "blocked": kind == "blocked",
                                        "rule_ids": base_rule_ids(event.get("rule_triggered") or [])}
            assert not unresolved, (f"{len(unresolved)} replayed requests answered an "
                                    f"unexpected status: {unresolved[:5]}")
            return decisions

        # ---- Control phase: feature off ----------------------------------
        put_policy(client_risk={"mode": "off"})
        print("PASS: control policy applied (client_risk off)", flush=True)
        # The control also records the scanner paths' own statuses (CRS
        # blocks some at PL1 — a blocked probe still scores managed-rule
        # hits — and the observe run must reproduce every status exactly).
        control_scanner_status = {path: container_request(container("upstream"), "GET", path)
                                  for path in SCANNER_PATHS}
        print(f"PASS: control scanner-path statuses "
              f"{json.dumps(control_scanner_status)}", flush=True)
        control_decisions = corpus_replay()
        control_blocked = sum(1 for d in control_decisions.values() if d["blocked"])
        control_records = risk_records()
        assert not control_records, "risk records exist with the feature off"
        print(f"PASS: control — {len(control_decisions)} benign cases replayed, "
              f"{control_blocked} blocked (pre-existing), zero risk records", flush=True)

        # The below-threshold probe corpus: the control run's own borderline
        # cases — corpus entries that passed while managed rules matched
        # (the design's "payloads the before-run lists as unblocked"). Only
        # simple bodies are interleaved (the scanner paths carry the volume).
        borderline = []
        for entry in corpus["requests"]:
            if entry["category"] in API_PROFILE_CATEGORIES or entry["method"] not in ("GET", "POST"):
                continue
            decision = control_decisions.get(entry["id"])
            if not decision or decision["blocked"] or not decision["rule_ids"]:
                continue
            body = corpus_request_body(entry)
            if body is not None and (len(body) > 4096 or b"\x00" in body):
                continue
            borderline.append({"id": entry["id"], "method": entry["method"],
                               "path": entry["path"],
                               "body": body.decode("utf-8", "replace") if body is not None else None,
                               "rule_ids": decision["rule_ids"]})
            if len(borderline) >= 8:
                break
        print(f"PASS: below-threshold probe corpus — {len(borderline)} corpus cases "
              f"pass with rule hits", flush=True)
        report["below_threshold_probes"] = borderline

        # ---- Scenario 1: the multi-request scanner (tier assignment) ----
        put_policy(client_risk={"mode": "observe", "half_life_s": HALF_LIFE_S})
        print("PASS: client_risk observe on (default weights and thresholds, "
              f"half-life {HALF_LIFE_S} s)", flush=True)

        def record_for(client_ip):
            return next((r for r in risk_records()
                         if r["identity_kind"] == "ip" and r["client_ip"] == client_ip), None)

        scanner_id = container("upstream")
        tiers_seen, probes_sent, borderline_hits = {}, 0, 0
        scanner_status = {}
        peak_ip = None
        for i in range(REACH_PROBES):
            path = SCANNER_PATHS[i % len(SCANNER_PATHS)]
            status = container_request(scanner_id, "GET", path)
            scanner_status[path] = status
            probes_sent += 1
            if borderline:
                probe = borderline[i % len(borderline)]
                container_request(scanner_id, probe["method"], probe["path"], probe["body"])
                borderline_hits += 1
            if (i + 1) % 3 == 0 or i + 1 == REACH_PROBES:
                records = [r for r in risk_records() if r["identity_kind"] == "ip"]
                if records and peak_ip is None:
                    peak_ip = records[0]["client_ip"]
                for record in records:
                    tier = record["tier"]
                    if tier not in tiers_seen:
                        tiers_seen[tier] = probes_sent
                if "block" in tiers_seen or "long_block" in tiers_seen:
                    # The status-equality assert below needs every scanner
                    # path probed at least once; corpus and detection growth
                    # on main can climb the ladder inside the first cycle
                    # (the block tier arrived before the two forwarded
                    # /vendor/phpunit shapes were reached), so the break
                    # waits for one complete pass over SCANNER_PATHS.
                    if len(scanner_status) == len(SCANNER_PATHS):
                        break
        assert peak_ip, "scanner client produced no record"
        assert scanner_status == control_scanner_status, (
            f"scanner-path statuses changed with the feature on: {scanner_status} vs "
            f"{control_scanner_status}")
        peak = record_for(peak_ip)
        print(f"PASS: scenario 1 reach — tiers {tiers_seen} after {probes_sent} scanner probes "
              f"(+{borderline_hits} borderline probes); peak score "
              f"{peak and peak['score']} tier {peak and peak['tier']}", flush=True)
        report["scenario1"] = {"requests_to_tier": tiers_seen, "scanner_probes": probes_sent,
                               "borderline_probes": borderline_hits,
                               "scanner_path_list": SCANNER_PATHS,
                               "scanner_path_status": scanner_status,
                               "peak_score": peak and peak["score"], "peak_tier": peak and peak["tier"]}

        # Decay phase: the helper-container client, a distinct identity,
        # probing one at a time until it stands at the challenge tier, then
        # two half-lives of silence.
        helper_ip = None
        helper_peak = None
        for i in range(REACH_PROBES):
            container_request(helper_id, "GET", SCANNER_PATHS[i % len(SCANNER_PATHS)])
            candidates = [r for r in risk_records() if r["identity_kind"] == "ip"
                          and r["client_ip"] != peak_ip]
            if candidates:
                helper_ip = candidates[0]["client_ip"]
                helper_peak = candidates[0]
                if helper_peak["tier"] in ("challenge", "block"):
                    break
        assert helper_peak, "decay client produced no record"
        stop_time = time.monotonic()
        print(f"PASS: scenario 1 decay clock started — helper record score "
              f"{helper_peak['score']} tier {helper_peak['tier']}", flush=True)
        report["scenario1"]["decay"] = {"peak_score": helper_peak["score"],
                                        "peak_tier": helper_peak["tier"],
                                        "half_life_s": HALF_LIFE_S}

        # ---- Scenario 2a: shared-IP benign population, no fingerprinting --
        observe_decisions = corpus_replay()
        rise = [case for case, d in observe_decisions.items()
                if d["blocked"] != control_decisions[case]["blocked"]
                or d["rule_ids"] != control_decisions[case]["rule_ids"]]
        assert not rise, f"false-positive rise on cases: {rise[:5]}"
        coarse = [{"client_ip": r["client_ip"], "score": r["score"], "tier": r["tier"],
                   "contributions": r["contributions"]}
                  for r in risk_records() if r["identity_kind"] == "ip"]
        # Scenario 1's scanner and decay-helper containers are known bad
        # identities by this point, not part of the benign population, so
        # the challenge-tier count excludes them — otherwise the metric
        # overstates benign identities at enforcement tiers.
        scenario1_ips = {peak_ip, helper_ip}
        benign_at_challenge = [r for r in coarse
                               if r["tier"] in ("challenge", "block", "long_block")
                               and r["client_ip"] not in scenario1_ips]
        print(f"PASS: scenario 2a — {len(observe_decisions)} benign cases, zero per-case "
              f"FP rise; coarse IP records {json.dumps([(r['client_ip'], r['score'], r['tier']) for r in coarse])}; "
              f"benign identities at challenge+: {len(benign_at_challenge)}", flush=True)
        report["scenario2a"] = {"cases": len(observe_decisions), "fp_rise": 0,
                                 "coarse_records": coarse,
                                 "benign_at_challenge": benign_at_challenge}

        # ---- Scenario 2b: fingerprinting on, distinct TLS clients ---------
        # HTTPS needs certificates: generate one covering both harness
        # hostnames and attach it to both sites (the fingerprint clients
        # present the site hostname as SNI, so the cert must match).
        cert_dir = temp / "cert"
        cert_dir.mkdir()
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(cert_dir / "key.pem"),
            "-out", str(cert_dir / "chain.pem"), "-days", "2", "-nodes",
            "-subj", "/CN=" + SITE_HOST,
            "-addext", f"subjectAltName=DNS:{SITE_HOST},DNS:{API_SITE_HOST}",
            "-addext", "basicConstraints=critical,CA:FALSE")
        cert_id = api("/api/certificates", "POST", {
            "name": "Risk harness", "chain_pem": (cert_dir / "chain.pem").read_text(),
            "private_key_pem": (cert_dir / "key.pem").read_text()}, 200)["id"]
        for site in (site_id, api_site_id):
            current = next(s for s in api("/api/sites") if s["id"] == site)
            api(f"/api/sites/{site}", "PUT", {
                "name": current["name"], "hostnames": current["hostnames"],
                "upstream": current["upstream"], "redirect_https": current["redirect_https"],
                "preserve_host": current["preserve_host"], "enabled": current["enabled"],
                "certificate_id": cert_id})
        print("PASS: TLS certificate attached to both sites", flush=True)

        def tls_ready():
            probe = fingerprint_contexts(1)[0]
            for host in (SITE_HOST, API_SITE_HOST):
                https_request(probe, "GET", "/", headers={"Host": host})
        eventually(tls_ready, seconds=60)
        print("PASS: TLS handshake ready on both hosts", flush=True)
        # Client fingerprinting is a site-level privacy decision (policies
        # inherit it): enable it on the site's protection override.
        current_site = next(s for s in api("/api/sites") if s["id"] == site_id)
        api(f"/api/sites/{site_id}", "PUT", {
            "name": current_site["name"], "hostnames": current_site["hostnames"],
            "upstream": current_site["upstream"], "redirect_https": current_site["redirect_https"],
            "preserve_host": current_site["preserve_host"], "enabled": current_site["enabled"],
            "certificate_id": cert_id,
            "protection": {"mode": "off", "requests_per_second": 20, "burst": 60,
                           "site_requests_per_second": 1000, "site_burst": 2000,
                           "bot_mode": "off", "client_ip_header": "x-forwarded-for",
                           "client_fingerprinting": True}})
        print("PASS: site client_fingerprinting on", flush=True)
        contexts = fingerprint_contexts(BENIGN_FINGERPRINTS + 1)
        # Pre-flight: keep only contexts whose TLS handshake the server
        # accepts (CBC suites are Go-supported but not guaranteed); each
        # surviving context is one distinct client fingerprint.
        working = []
        for context in contexts:
            try:
                https_request(context, "GET", "/", headers={"Host": SITE_HOST})
                working.append(context)
            except OSError:
                continue
        assert len(working) >= 2, f"only {len(working)} TLS contexts usable"
        if len(working) < BENIGN_FINGERPRINTS + 1:
            print(f"NOTE: {len(working)} of {len(contexts)} TLS contexts usable "
                  f"(the rest failed the handshake)", flush=True)
        bad_context = working[-1]
        benign_contexts = working[:-1]
        entries = list(corpus["requests"])
        bad_probe_index = 0
        benign_requests = 0
        bad_probes = 0
        for index, entry in enumerate(entries):
            slot = index % len(benign_contexts)
            body = corpus_request_body(entry)
            headers = corpus_headers(entry)
            profile = "api" if entry["category"] in API_PROFILE_CATEGORIES else "web"
            headers.update({"Host": API_SITE_HOST if profile == "api" else SITE_HOST,
                            "User-Agent": "Aegis-risk-corpus/1.0"})
            if body is not None:
                headers.setdefault("Content-Type", "application/octet-stream")
            https_request(benign_contexts[slot], entry["method"], entry["path"], body=body, headers=headers)
            benign_requests += 1
            # The bad actor interleaved: one scanner probe per five corpus
            # requests, on its own fingerprint.
            if index % 5 == 4:
                https_request(bad_context, "GET", SCANNER_PATHS[bad_probe_index % len(SCANNER_PATHS)],
                              headers={"Host": SITE_HOST, "User-Agent": "Aegis-risk-bad/1.0"})
                bad_probe_index += 1
                bad_probes += 1
        time.sleep(2)
        fingerprints = [r for r in risk_records() if r["identity_kind"] == "fingerprint"]
        # The bad actor is the fingerprint holding the scanner contributions;
        # every other fingerprint is a benign corpus client.
        benign_fp = [r for r in fingerprints
                     if r["contributions"].get("scanner_paths", {}).get("count", 0) < 5]
        benign_fp_at_challenge = [r["id"] for r in benign_fp
                                  if r["tier"] in ("challenge", "block", "long_block")]
        # The bad actor is the fingerprint holding the scanner contributions.
        bad_records = [r for r in fingerprints
                       if r["contributions"].get("scanner_paths", {}).get("count", 0) >= 5]
        print(f"PASS: scenario 2b — {benign_requests} corpus requests over "
              f"{len(benign_fp)} benign fingerprint records plus the bad actor; "
              f"benign fingerprints at challenge+: {len(benign_fp_at_challenge)}; "
              f"bad actor tiers {[r['tier'] for r in bad_records]}", flush=True)
        # The API-profile corpus entries went to the API site, whose
        # fingerprinting stays off, so their contributions landed on that
        # site's coarse host record — outside this scenario's fingerprint
        # claim (2a already measures the coarse worst case). Record where
        # they landed so the reader does not have to infer it.
        api_site_rows = api(f"/api/client-risk?site_id={api_site_id}&limit=100")
        api_site_records = api_site_rows["clients"] if isinstance(api_site_rows, dict) else api_site_rows
        api_site_coarse = {r["client_ip"]: r["tier"] for r in api_site_records
                           if r["identity_kind"] == "ip"}
        report["scenario2b"] = {"corpus_requests": benign_requests, "bad_actor_probes": bad_probes,
                                "fingerprint_records": len(fingerprints),
                                "benign_at_challenge": len(benign_fp_at_challenge),
                                "fingerprint_tiers": {r["id"]: r["tier"] for r in fingerprints},
                                "bad_actor_tiers": [r["tier"] for r in bad_records],
                                "api_site_coarse_tiers": api_site_coarse}

        # ---- Scenario 1 decay: two half-lives -----------------------------
        remaining = 2 * HALF_LIFE_S - (time.monotonic() - stop_time)
        if remaining > 0:
            print(f"waiting {remaining:.0f} s for two half-lives of decay", flush=True)
            time.sleep(remaining)
        decayed = next((r for r in risk_records()
                        if r["identity_kind"] == "ip" and r["client_ip"] == helper_peak["client_ip"]), None)
        decay_ok = decayed is not None and decayed["tier"] == "none"
        report["scenario1"]["decay"]["after_two_half_lives"] = {
            "tier": decayed and decayed["tier"], "score": decayed and decayed["score"],
            "ok": decay_ok}
        print(f"PASS: scenario 1 decay — after two half-lives the helper record is "
              f"tier {decayed and decayed['tier']} score {decayed and decayed['score']}", flush=True)
        assert decay_ok, "record did not decay below the log tier within two half-lives"

        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "risk-efficacy-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(f"PASS: report written to {out_dir.resolve()}/risk-efficacy-report.json", flush=True)
        print("RESULT: " + json.dumps({
            "scenario1_requests_to_tier": report["scenario1"]["requests_to_tier"],
            "scenario1_decay_ok": decay_ok,
            "scenario2a_benign_at_challenge": len(report["scenario2a"]["benign_at_challenge"]),
            "scenario2b_benign_at_challenge": report["scenario2b"]["benign_at_challenge"]}), flush=True)

    except BaseException:
        print(dc("logs", "--no-color", "--tail", "30", "app", check=False).stdout, file=sys.stderr)
        raise
    finally:
        if helper_name:
            run("docker", "rm", "-f", helper_name, check=False)
        try:
            dc("down", "--volumes", "--remove-orphans", check=False)
        finally:
            test_networks.cleanup_project(PROJECT)
            for name, value in env_old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
