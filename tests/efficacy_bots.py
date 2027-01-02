#!/usr/bin/env python3
"""Bot intelligence efficacy scenarios (issue #366, stage 2 of #240).

The single-request harness (tests/efficacy.py) sends one request per case, so
the behavioural bot scenarios cannot be expressed there. This harness brings
the multi-request case model: tests/efficacy/bots/*.json, one scenario per
file, loaded by efficacy_lib.bot_scenarios(). Each scenario is a sequence of
requests, the policy applied for the sequence and the access-row outcome the
sequence must produce:

  - scripted-scraper: a browser-claiming script fetches ten pages at a fixed
    cadence and no static asset;
  - credential-stuffing-loop: six failed sign-in form posts from one client;
  - spoofed-crawler: a Googlebot claim from an address that does not verify;
  - verified-crawler-passthrough: a Googlebot claim from an address whose
    reverse DNS forward-confirms to the vendor domain (the harness maps the
    published-port gateway address to the vendor crawler name in the app
    container's hosts file and pins the compose subnet so the gateway address
    is known).

Each scenario with `client: helper` runs its request sequence from its own
helper container on the compose network, so every sequence has its own source
address and session state; the pass-through scenario runs from the harness
host through the published port (the mapped gateway address). A scenario's
optional `warmup` requests run from the harness host before its sequence, to
establish site state such as a static asset fetch (the scripted scraper warms
up the application's stylesheet so the site is known to serve static assets).

Every scenario with `fp_check: legit-corpus` also replays the whole
legitimate corpus (tests/efficacy/legit/corpus.json) twice under that
scenario's policy: once with the bot intelligence modes off (the control) and
once with them on (the scenario's policy). The feature-on replay must produce
the same status for every case as the control, record no bot_* signal and add
no bot intelligence contribution to a client risk record: the false-positive
check the issue asks for.

The isolated stack, policy setup and access-event collection follow
tests/efficacy.py and tests/efficacy_risk.py. Reproduce from the repo root:
python3 tests/efficacy_bots.py --out <dir>. Docker is required.
"""

import argparse
import contextlib
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from efficacy_lib import (API_PROFILE_CATEGORIES, API_SITE_HOST, ECHO, ROOT, SITE_HOST,
                          aegis_commit, aegis_dirty, bot_expect_failures, bot_scenarios,
                          bot_signals_on_row, corpus, corpus_headers, corpus_request_body,
                          eventually, run)
import test_networks

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--image", default="aegis-waf:efficacy", help="Aegis image tag (built from this checkout unless --no-build)")
parser.add_argument("--no-build", action="store_true", help="skip building the image, require --image to exist")
parser.add_argument("--out", default=".", help="directory for bot-scenarios-report.json")
args = parser.parse_args()
IMAGE = args.image
PROJECT = "aegis-bots-" + secrets.token_hex(4)
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
# The crawler name the app container resolves the published-port gateway
# address to; it sits under the verified Googlebot suffix (googlebot.com).
CRAWLER_NAME = "crawler.googlebot.com"
BOT_RISK_CLASSES = ("session_behaviour", "endpoint_sequences", "bot_reputation")


with tempfile.TemporaryDirectory(prefix="aegis-bots-") as temp:
    temp = Path(temp)
    (temp / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", temp / "scripts/bootstrap-secrets.py")
    run(sys.executable, str(temp / "scripts/bootstrap-secrets.py"))
    secret_dir = temp / "secrets"
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {IMAGE}", flush=True)
        run("docker", "build", "-t", IMAGE, str(ROOT))
    network = test_networks.ComposeNetwork(PROJECT, temp)
    override = {
        "services": {
            "app": {"image": IMAGE, "pull_policy": "never",
                    "networks": {"default": {"aliases": [SITE_HOST]}},
                    "extra_hosts": [f"{CRAWLER_NAME}:{network.gateway}"]},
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
    old_publish = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
    for key in old_publish:
        os.environ[key] = "127.0.0.1:0"
    compose = ["docker", "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
               "-f", str(network.path)]

    def rewrite_network() -> str:
        subnet = network.rewrite()
        override["services"]["app"]["extra_hosts"] = [f"{CRAWLER_NAME}:{network.gateway}"]
        overlay.write_text(json.dumps(override))
        return subnet

    def dc(*cmd, **kw):
        if cmd and cmd[0] == "up":
            return test_networks.retry_on_overlap(lambda: run(*compose, *cmd, **kw), rewrite_network)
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

    def public_request(method, path, body=None, headers=None, timeout=60):
        connection = http.client.HTTPConnection("127.0.0.1", port("app", 8080), timeout=timeout)
        with contextlib.closing(connection):
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            response.read()
            return response.status, response.getheader("X-Request-ID")

    def helper_request(helper, requests):
        """Run one scenario's request sequence from a helper container on the
        compose network (its own source address, distinct from the gateway).
        One Node process sends the sequence with the scenario's delays and
        prints one JSON line per response carrying the status and the
        gateway's correlation header, so every response maps to its access
        row by X-Request-ID."""
        script = ("const http=require('http');const reqs=JSON.parse(process.argv[1]);"
                  "const sleep=ms=>new Promise(r=>setTimeout(r,ms));"
                  "(async()=>{for(let i=0;i<reqs.length;i++){const r=reqs[i];"
                  "if(r.delay_ms)await sleep(r.delay_ms);"
                  "const out=await new Promise((resolve,reject)=>{"
                  "const q=http.request({host:'app',port:8080,path:r.path,method:r.method,headers:r.headers},"
                  "res=>{res.resume();res.on('end',()=>resolve({i,status:res.statusCode,id:res.headers['x-request-id']||''}));});"
                  "q.on('error',reject);if(r.body)q.write(r.body);q.end();});"
                  "console.log(JSON.stringify(out));}})();")
        result = run("docker", "exec", helper, "node", "-e", script, json.dumps(requests))
        replies = []
        for line in result.stdout.splitlines():
            if line.strip().startswith("{"):
                replies.append(json.loads(line))
        assert len(replies) == len(requests), (f"helper sequence answered {len(replies)} of {len(requests)} requests: "
                                               f"{(result.stderr or '')[-200:]}")
        return [(reply["status"], reply["id"]) for reply in sorted(replies, key=lambda reply: reply["i"])]

    def docker_log_events():
        output = run("docker", "logs", container("app"))
        return [json.loads(line) for line in output.stdout.splitlines() if line.strip().startswith("{")]

    def collect_events(request_ids):
        def collect():
            events = {e["request_id"]: e for e in docker_log_events() if "request_id" in e}
            missing = [rid for rid in request_ids if rid not in events]
            assert not missing, f"{len(missing)} requests missing from Aegis logs"
            return events
        return eventually(collect, seconds=120)

    def bot_risk_contributions():
        """Count the bot intelligence contributions across the client risk
        records of both sites, following the listing cursor."""
        found = {}
        for site in SITE_IDS.values():
            cursor = None
            while True:
                query = f"/api/client-risk?site_id={site}&limit=100"
                if cursor is not None:
                    query += f"&cursor={urllib.parse.quote(str(cursor))}"
                data = api(query)
                for row in data.get("clients") or []:
                    for name in BOT_RISK_CLASSES:
                        count = ((row.get("contributions") or {}).get(name) or {}).get("count", 0)
                        if count:
                            found[name] = found.get(name, 0) + count
                cursor = data.get("next_cursor")
                if not cursor:
                    break
        return found

    helpers = []
    try:
        dc("config", "--quiet")
        dc("up", "--no-build", "--wait", "--wait-timeout", "120", "db", "upstream", "app")
        print(f"PASS: isolated stack up (compose project {PROJECT}, subnet {network.subnet})", flush=True)
        password = secrets.token_urlsafe(32)
        api("/api/setup", "POST", {"username": "bots-admin", "password": password,
            "secret": (secret_dir / "bootstrap_secret").read_text().strip()}, 201)
        csrf = api("/api/login", "POST", {"username": "bots-admin", "password": password})["csrf"]
        SITE_IDS = {
            SITE_HOST: api("/api/sites", "POST", {"name": "Bots", "hostnames": [SITE_HOST],
                "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
                "enabled": True})["id"],
            API_SITE_HOST: api("/api/sites", "POST", {"name": "Bots API", "hostnames": [API_SITE_HOST],
                "upstream": "http://upstream:8000", "redirect_https": False, "preserve_host": True,
                "enabled": True, "traffic_profile": "api"})["id"],
        }
        baseline = next(policy for policy in api("/api/policies") if policy["built_in"])

        def write_spec():
            spec = baseline["spec"]
            out = {key: value for key, value in spec.items() if key not in ("groups", "community_mitigations")}
            out["groups"] = [{"name": group.get("name"), "path_prefix": group.get("path_prefix"),
                              "methods": group.get("methods") or [],
                              "rule_ids": [rule["rule_id"] for rule in group.get("rules") or []]}
                             for group in spec.get("groups") or []]
            community = spec.get("community_mitigations")
            if community is not None:
                out["community_mitigations"] = {"enabled": community.get("enabled"), "mode": community.get("mode"),
                    "update_mode": community.get("update_mode"),
                    "rule_ids": [rule["rule_id"] for rule in community.get("rules") or []]}
            return out

        def put_policy(settings):
            out = write_spec()
            for key in ("mode", "bot_enabled", "bot_challenge", "bot_intelligence", "client_risk"):
                if key in settings:
                    out[key] = settings[key]
            current = next(policy for policy in api("/api/policies") if policy["built_in"])
            api(f"/api/policies/{current['id']}", "PUT", {"spec": out, "revision": current["revision"],
                "applications": [{"site_id": SITE_IDS[SITE_HOST], "source_cidrs": [], "priority": 10000},
                                 {"site_id": SITE_IDS[API_SITE_HOST], "source_cidrs": [], "priority": 10000}]})
            # The running snapshot refreshes from the database every 2 seconds.
            time.sleep(3)

        def run_scenario(scenario):
            """Send one scenario's request sequence and return the recorded
            access rows. A helper-client scenario gets its own helper
            container, so each sequence has its own source address and
            session state."""
            put_policy(scenario["policy"])
            # The warm-up requests run from the harness host first: they are
            # not part of the expected rows, they only establish site state
            # (a static asset fetch) for the sequence that follows.
            for index, req in enumerate(scenario.get("warmup") or []):
                status, request_id = public_request(req["method"], req["path"],
                    headers={"Host": scenario["host"], "User-Agent": BROWSER_UA,
                             "X-Efficacy-Id": f"bot-{scenario['id']}-warmup-{index}"})
                assert status == 200 and request_id, f"{scenario['id']}: warm-up request answered {status}, id {request_id!r}"
            sent = []
            prepared = []
            for index, req in enumerate(scenario["requests"]):
                headers = dict(req.get("headers") or {})
                headers.setdefault("Host", scenario["host"])
                headers.setdefault("User-Agent", req.get("user_agent", BROWSER_UA))
                if req.get("accept"):
                    headers["Accept"] = req["accept"]
                headers["X-Efficacy-Id"] = f"bot-{scenario['id']}-{index}"
                body = req.get("body")
                prepared.append({"method": req["method"], "path": req["path"], "headers": headers,
                                 "body": body, "delay_ms": req.get("delay_ms") or 0})
                sent.append({"id": f"{scenario['id']}/{index}"})
            if scenario["client"] == "helper":
                helper = f"{PROJECT}-{scenario['id']}"
                run("docker", "run", "-d", "--name", helper, "--label",
                    f"com.docker.compose.project={PROJECT}", "--network", f"{PROJECT}_default",
                    "node:22-alpine", "sleep", "7200")
                helpers.append(helper)
                replies = helper_request(helper, prepared)
            else:
                replies = []
                for item in prepared:
                    if item["delay_ms"]:
                        time.sleep(item["delay_ms"] / 1000)
                    payload = None if item["body"] is None else item["body"].encode("utf-8")
                    replies.append(public_request(item["method"], item["path"], body=payload, headers=item["headers"]))
            for row, (status, request_id) in zip(sent, replies):
                assert request_id, f"{row['id']}: response carried no X-Request-ID"
                row["status"], row["request_id"] = status, request_id
            events = collect_events([row["request_id"] for row in sent])
            rows = []
            for row in sent:
                event = events.get(row["request_id"], {})
                rows.append({"id": row["id"], "status": row["status"],
                             "signals": bot_signals_on_row(event),
                             "reasons": list((event.get("bot") or {}).get("reasons") or [])})
            return rows

        def corpus_replay(tag):
            """Replay the legitimate corpus under the applied policy and return
            per-case statuses and bot signals, keyed by corpus id."""
            sent = []
            for entry in corpus["requests"]:
                body = corpus_request_body(entry)
                headers = corpus_headers(entry)
                profile = "api" if entry["category"] in API_PROFILE_CATEGORIES else "web"
                headers.update({"Host": API_SITE_HOST if profile == "api" else SITE_HOST,
                                "User-Agent": "Aegis-bots-corpus/1.0", "X-Efficacy-Id": f"{tag}-{entry['id']}"})
                if body is not None:
                    headers.setdefault("Content-Type", "application/octet-stream")
                status, request_id = public_request(entry["method"], entry["path"], body=body, headers=headers)
                assert request_id, f"{entry['id']}: response carried no X-Request-ID"
                sent.append({"id": entry["id"], "status": status, "request_id": request_id})
            events = collect_events([row["request_id"] for row in sent])
            return {row["id"]: {"status": row["status"], "signals": bot_signals_on_row(events.get(row["request_id"], {}))}
                    for row in sent}

        control_cache = {}

        def control_corpus(settings):
            """The control replay: the scenario's policy with all three bot
            intelligence modes off (the before/after discipline of
            tests/efficacy_risk.py). Cached per distinct non-bot policy."""
            key = json.dumps({name: value for name, value in settings.items() if name != "bot_intelligence"}, sort_keys=True)
            if key not in control_cache:
                control = dict(settings)
                control["bot_intelligence"] = {"session_behaviour": "off", "endpoint_sequences": "off", "reputation": "off"}
                put_policy(control)
                control_cache[key] = corpus_replay(f"control-{len(control_cache)}")
            return control_cache[key]

        def corpus_fp_check(scenario):
            """Replay the legitimate corpus with the scenario's bot intelligence
            modes on: no case may change status against the control replay,
            carry a bot signal or add a bot intelligence contribution."""
            control = control_corpus(scenario["policy"])
            before = bot_risk_contributions()
            put_policy(scenario["policy"])
            rows = corpus_replay(f"fp-{scenario['id']}")
            changed = []
            flagged = []
            for case_id, row in rows.items():
                if row["status"] != control[case_id]["status"]:
                    changed.append({"id": case_id, "status": row["status"], "control": control[case_id]["status"]})
                if row["signals"]:
                    flagged.append({"id": case_id, "signals": row["signals"]})
            contributions = bot_risk_contributions()
            added = {name: count - before.get(name, 0) for name, count in contributions.items()
                     if count > before.get(name, 0)}
            return {"scenario": scenario["id"], "cases": len(rows), "status_changes": changed,
                    "bot_signals": flagged, "risk_contributions_added": added,
                    "pass": not changed and not flagged and not added}

        scenarios = bot_scenarios()
        assert scenarios, "no bot scenarios found"
        results = []
        failed = False
        for scenario in scenarios:
            rows = run_scenario(scenario)
            failures = bot_expect_failures(scenario["expect"], rows)
            record = {"id": scenario["id"], "path": scenario["path"], "sha256": scenario["sha256"],
                      "statuses": [row["status"] for row in rows],
                      "signals": sorted({signal for row in rows for signal in row["signals"]}),
                      "reasons": sorted({reason for row in rows for reason in row["reasons"]}),
                      "failures": failures}
            results.append(record)
            if failures:
                failed = True
                print(f"FAIL: scenario {scenario['id']} — {'; '.join(failures)}", flush=True)
            else:
                print(f"PASS: scenario {scenario['id']} — statuses {record['statuses']}, signals {record['signals']}", flush=True)

        fp_checks = []
        for scenario in scenarios:
            if scenario.get("fp_check") != "legit-corpus":
                continue
            check = corpus_fp_check(scenario)
            fp_checks.append(check)
            if check["pass"]:
                print(f"PASS: false positives — {scenario['id']} policy, {check['cases']} corpus cases, "
                      f"same statuses as the control, 0 bot signals, 0 added bot risk contributions", flush=True)
            else:
                failed = True
                print(f"FAIL: false positives — {scenario['id']} policy: status_changes={check['status_changes'][:5]} "
                      f"bot_signals={check['bot_signals'][:5]} contributions={check['risk_contributions_added']}", flush=True)

        report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  "commit": aegis_commit, "dirty": aegis_dirty, "image": IMAGE,
                  "scenarios": results, "false_positive_checks": fp_checks,
                  "verdict": "FAIL" if failed else "PASS"}
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "bot-scenarios-report.json").write_text(json.dumps(report, indent=2) + "\n")
        if failed:
            print(f"FAIL: bot scenarios report written to {out_dir.resolve()}/bot-scenarios-report.json", flush=True)
            raise SystemExit(1)
        print(f"PASS: bot scenarios report written to {out_dir.resolve()}/bot-scenarios-report.json", flush=True)
    finally:
        for helper in helpers:
            run("docker", "rm", "-f", helper, check=False)
        try:
            dc("down", "--volumes", "--remove-orphans", check=False)
        finally:
            test_networks.cleanup_project(PROJECT)
            for key, value in old_publish.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
