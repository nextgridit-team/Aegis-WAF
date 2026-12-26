#!/usr/bin/env python3
"""Request-smuggling and parser-differential harness.

Build the gateway image first (or pass one), then run:

    python3 tests/request-smuggling.py [image] [--report PATH]

The harness starts an isolated Compose project with PostgreSQL, the gateway
image and three reference upstreams (Go net/http, Node and nginx) on
documentation hosts. It sends every recorded case through the gateway to all
three references and records what Aegis inspected and what each upstream
received. The exit status is non-zero when a case's observed outcome differs
from its recorded expectation.
"""
import argparse
import base64
import contextlib
import datetime
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import request_smuggling_lib as lib
import request_smuggling_cases as cases

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = "aegis-waf:verification"


def run(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {args[0]} {args[1]}\n{result.stderr}")
    return result


def eventually(fn, seconds=120, interval=0.5):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except (AssertionError, OSError, urllib.error.URLError, RuntimeError) as error:
            last = error
            time.sleep(interval)
    raise AssertionError("Timed out waiting for test condition") from last


def write_secrets(secret_dir):
    secret_dir.mkdir()
    password = secrets.token_hex(32)
    values = {
        "postgres_password": password,
        "database_url": f"postgres://aegis_waf:{password}@db:5432/aegis_waf?sslmode=disable",
        "encryption_key": base64.b64encode(secrets.token_bytes(32)).decode(),
        "bootstrap_secret": secrets.token_urlsafe(48),
    }
    for name, value in values.items():
        path = secret_dir / name
        path.write_text(value + "\n")
        path.chmod(0o444)
    return values["bootstrap_secret"]


def write_upstreams(workdir):
    workdir.mkdir(parents=True)
    (workdir / "go").mkdir()
    (workdir / "node").mkdir()
    (workdir / "nginx").mkdir()
    files = {
        workdir / "go" / "go.mod": lib.GO_UPSTREAM_MODULE,
        workdir / "go" / "main.go": lib.GO_UPSTREAM,
        workdir / "node" / "main.js": lib.NODE_UPSTREAM,
        workdir / "nginx" / "nginx.conf": lib.NGINX_CONF,
    }
    for path, content in files.items():
        path.write_text(content)
        path.chmod(0o644)
    for directory in (workdir, workdir / "go", workdir / "node", workdir / "nginx"):
        directory.chmod(0o755)


def build_override(image, workdir, secret_dir, bootstrap_secret):
    def upstream(name, image_name, port, entrypoint, command, volumes, env=None, tmpfs_size="128m"):
        service = {
            "image": image_name,
            "pull_policy": "if_not_present",
            "user": "10001:10001",
            "entrypoint": entrypoint,
            "command": command,
            "ports": [f"127.0.0.1:0:{port}"],
            "read_only": True,
            "tmpfs": [f"/tmp:rw,exec,nosuid,size={tmpfs_size},mode=1777"],
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "volumes": volumes,
            "healthcheck": {
                "test": ["CMD-SHELL", f"wget -q -O /dev/null http://127.0.0.1:{port}/__control/ping || exit 1"],
                "interval": "2s",
                "timeout": "3s",
                "retries": 60,
            },
        }
        if env:
            service["environment"] = env
        return service

    go_env = {"HOME": "/tmp", "GOPATH": "/tmp/gopath", "GOCACHE": "/tmp/go-cache", "GOTOOLCHAIN": "local"}
    services = {
        "app": {"image": image, "pull_policy": "never"},
        "upstream_go": upstream(
            "upstream_go", "golang:1.26-alpine", 8000,
            ["sh", "-c"],
            ["cd /srv && go build -o /tmp/framing-echo . && exec /tmp/framing-echo"],
            [f"{workdir / 'go'}:/srv:ro"], go_env, "1g"),
        "upstream_node": upstream(
            "upstream_node", "node:22-alpine", 8001,
            ["node"], ["/srv/main.js"], [f"{workdir / 'node'}:/srv:ro"]),
        "upstream_nginx": upstream(
            "upstream_nginx", "nginx:stable-alpine", 8080,
            ["nginx"], ["-g", "daemon off;"],
            [f"{workdir / 'nginx' / 'nginx.conf'}:/etc/nginx/nginx.conf:ro"]),
    }
    services["upstream_go"]["ports"].append("127.0.0.1:0:8002")
    services["upstream_nginx"]["depends_on"] = {"upstream_go": {"condition": "service_healthy"}}
    overlay = {
        "services": services,
        "secrets": {
            name: {"file": str(secret_dir / name)}
            for name in ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")
        },
    }
    overlay_path = workdir / "override.json"
    overlay_path.write_text(json.dumps(overlay))
    return overlay_path


class Stack:
    def __init__(self, image, temp, bootstrap_secret):
        self.temp = temp
        self.bootstrap_secret = bootstrap_secret
        self.project = "aegis-smuggle-" + secrets.token_hex(4)
        self.workdir = temp / "upstreams"
        write_upstreams(self.workdir)
        secret_dir = temp / "secrets"
        self.bootstrap_secret = write_secrets(secret_dir)
        override = build_override(image, self.workdir, secret_dir, self.bootstrap_secret)
        self.env_old = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
        for key in self.env_old:
            os.environ[key] = "127.0.0.1:0"
        self.compose = ["docker", "compose", "-p", self.project, "-f", str(ROOT / "compose.yaml"), "-f", str(override)]
        self.jar = None
        self.cssrf = ""

    def dc(self, *args, **kwargs):
        return run(*self.compose, *args, **kwargs)

    def container(self, service):
        return self.dc("ps", "-a", "-q", service).stdout.strip()

    def port(self, service, internal):
        value = self.dc("port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), f"{service} port is not bound to localhost: {value}"
        return int(value.rsplit(":", 1)[1])

    def up(self):
        self.dc("config", "--quiet")
        self.dc("up", "--no-build", "--wait", "--wait-timeout", "240", "db", "upstream_go", "upstream_node", "upstream_nginx", "app")

    def down(self):
        self.dc("down", "--volumes", "--remove-orphans", check=False)
        for name, value in self.env_old.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class Management:
    def __init__(self, port, bootstrap_secret):
        self.port = port
        self.bootstrap_secret = bootstrap_secret
        self.jar = urllib.request.HTTPCookieProcessor()
        self.opener = urllib.request.build_opener(self.jar)
        self.cssrf = ""

    def call(self, path, method="GET", body=None, expected=200):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "aegis-waf",
                "X-CSRF-Token": self.cssrf,
            },
        )
        try:
            response = self.opener.open(request, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = {"raw": raw[:400].decode("latin1")}
            if response.status != expected:
                raise AssertionError(f"{method} {path}: HTTP {response.status}, expected {expected}: {json.dumps(data)[:400]}")
            return data

    def login(self):
        password = secrets.token_urlsafe(24)
        self.call("/api/setup", "POST", {
            "username": "framing-admin",
            "password": password,
            "secret": self.bootstrap_secret,
        }, expected=201)
        self.cssrf = self.call("/api/login", "POST", {"username": "framing-admin", "password": password})["csrf"]


def issue_certificate(client, workdir):
    chain, key = workdir / "chain.pem", workdir / "key.pem"
    san = ",".join("DNS:" + host for host in lib.HOSTS.values())
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(key), "-out", str(chain), "-days", "30",
        "-subj", "/CN=go.framing.example",
        "-addext", f"subjectAltName={san}",
        "-addext", "basicConstraints=critical,CA:FALSE")
    return client.call("/api/certificates", "POST", {
        "name": "Framing reference",
        "chain_pem": chain.read_text(),
        "private_key_pem": key.read_text(),
    })["id"]


def configure(stack, client, temp):
    certificate_id = issue_certificate(client, temp)
    site_ids = {}
    upstreams = {"go": "http://upstream_go:8000", "node": "http://upstream_node:8001", "nginx": "http://upstream_nginx:8080"}
    for stage in lib.SERVICES:
        site_ids[stage] = client.call("/api/sites", "POST", {
            "name": f"Framing {stage}",
            "hostnames": [lib.HOSTS[stage]],
            "upstream": upstreams[stage],
            "certificate_id": certificate_id,
            "redirect_https": False,
            "preserve_host": True,
            "enabled": True,
        })["id"]
    policies = client.call("/api/policies")
    baseline = next(policy for policy in policies if policy["built_in"])
    applications = [{"site_id": site_id, "source_cidrs": [], "priority": 10000} for site_id in site_ids.values()]
    client.call(f"/api/policies/{baseline['id']}", "PUT", {
        "spec": baseline["spec"],
        "revision": baseline["revision"],
        "applications": applications,
    })
    return site_ids, baseline["id"]


def http_get(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, response.read()


def wait_routes(http_port, client, baseline_id, http_get):
    for stage in lib.SERVICES:
        host = lib.HOSTS[stage]

        def probe(host=host):
            request = urllib.request.Request(f"http://127.0.0.1:{http_port}/warmup?host={host}")
            request.add_header("Host", host)
            with urllib.request.urlopen(request, timeout=10) as response:
                assert response.status == 200, f"{host}: {response.status}"
                request_id = response.headers.get("X-Request-ID")
                assert request_id, f"{host}: no request id"
            row = None
            row_deadline = time.monotonic() + 10
            while row is None:
                rows = client.call(f"/api/access-logs?request_id={request_id}")["rows"]
                if rows:
                    row = rows[0]
                    break
                assert time.monotonic() < row_deadline, "access row missing"
                time.sleep(0.3)
            assert row.get("policy_id") == baseline_id, f"{host}: policy not active yet ({row.get('policy_id')})"
            managed = row.get("managed_signatures") or {}
            assert managed.get("set_id"), f"{host}: managed signatures not active yet"
        eventually(probe, seconds=120)


def row_summary(row):
    if not row:
        return None
    managed = row.get("managed_signatures") or {}
    return {
        "status": row.get("status"),
        "blocked": row.get("blocked"),
        "response_source": row.get("response_source"),
        "signals": row.get("signals") or [],
        "rule_ids": managed.get("rule_ids") or [],
        "inspection": managed.get("inspection") or "",
        "request_body_error": managed.get("request_body_error") or "",
    }


def wire_statuses(wire):
    return [response["status"] for response in wire.get("responses", [])]


def response_request_ids(wire):
    ids = []
    for response in wire.get("responses", []):
        values = response.get("headers", {}).get("x-request-id") or []
        if values:
            ids.append(values[0])
    return ids


def is_waf_rejection(row):
    if not row:
        return False
    if row.get("blocked"):
        return True
    source = row.get("response_source") or ""
    return source in ("waf", "gateway_error") and int(row.get("status") or 0) >= 400


def build_stage(case, stage, wire, receipts, nginx_log, rows):
    requests = [lib.canonical_request(item) for item in receipts]
    row = rows[0] if rows else None
    forwarded = bool(receipts) or (row is not None and not is_waf_rejection(row) and (row.get("response_source") or "") not in ("waf", "gateway_error"))
    if row is not None:
        forwarded = forwarded or not is_waf_rejection(row)
    rejected = False
    if row is not None:
        rejected = is_waf_rejection(row)
    elif not receipts:
        statuses = wire_statuses(wire)
        if case["transport"] == "h2":
            rejected = True
        elif statuses and all(status >= 400 for status in statuses):
            rejected = True
        elif not statuses and (wire.get("closed") or wire.get("error")):
            rejected = True
    if not rejected and receipts:
        forwarded = True
    stage_result = {
        "aegis_rejected": rejected,
        "forwarded": forwarded,
        "receipt_count": len(receipts),
        "requests": requests,
        "aegis_body_error": (row_summary(row) or {}).get("request_body_error", ""),
        "aegis_detail": row_summary(row),
        "wire_statuses": wire_statuses(wire),
    }
    if case["transport"] == "h2":
        stage_result["wire_statuses"] = [wire.get("responded")]
        stage_result["h2"] = {key: wire.get(key) for key in ("responded", "rst_error", "goaway_error", "closed", "error")}
    else:
        stage_result["wire_error"] = wire.get("error", "")
        stage_result["wire_closed"] = bool(wire.get("closed"))
    if nginx_log:
        stage_result["nginx"] = nginx_log[:4]
    return stage_result


def fetch_receipts(port, path):
    status, body = http_get(f"http://127.0.0.1:{port}{path}")
    assert status == 200
    return json.loads(body)


def nginx_receipts(stack):
    container = stack.container("upstream_nginx")
    result = run("docker", "logs", container, check=False)
    lines = []
    for line in (result.stdout + result.stderr).splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("event") == "receipt":
            lines.append(entry)
    return lines


def iso_to_epoch(value):
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def fetch_rows_for_ids(client, request_ids, seconds=30):
    wanted = set(request_ids)
    found = {}
    deadline = time.monotonic() + seconds
    while wanted and time.monotonic() < deadline:
        for request_id in list(wanted):
            rows = client.call(f"/api/access-logs?request_id={request_id}")["rows"]
            if rows:
                found[request_id] = rows[0]
                wanted.discard(request_id)
        if wanted:
            time.sleep(0.5)
    return found


def fetch_h2_rows(client, site_ids, start_time):
    rows = {}
    for stage in lib.SERVICES:
        collected = []
        cursor = None
        while True:
            path = f"/api/access-logs?site_id={site_ids[stage]}&from={start_time}&limit=200"
            if cursor:
                path += f"&cursor={cursor}"
            page = client.call(path)
            collected.extend(page["rows"])
            cursor = page.get("next_cursor")
            if not cursor:
                break
        collected.sort(key=lambda row: int(row.get("id") or 0))
        rows[stage] = collected
    return rows


def run_http_cases(cases_list, http_port, direct_port, results, request_ids):
    for case in cases_list:
        if case["transport"] != "http1":
            continue
        for stage in lib.SERVICES:
            host = lib.HOSTS[stage]
            exchanges = case["exchanges"](host, case["id"])
            wire = lib.raw_http_exchange(http_port, exchanges, timeout=4.0)
            results.setdefault(case["id"], {})[stage] = {"wire": wire}
            request_ids.extend(response_request_ids(wire))
        direct_exchanges = case["exchanges"](lib.HOSTS["go"], case["id"])
        direct_wire = lib.raw_http_exchange(direct_port, direct_exchanges, timeout=4.0)
        results[case["id"]]["direct"] = {"wire": direct_wire}


def run_h2_cases(cases_list, https_port, results):
    timings = {}
    for case in cases_list:
        if case["transport"] != "h2":
            continue
        for stage in lib.SERVICES:
            host = lib.HOSTS[stage]
            spec = case["h2"](host, case["id"])
            started = time.time()
            wire = lib.h2_exchange(https_port, host, spec["headers"], spec.get("body") or b"", timeout=5.0)
            finished = time.time()
            results.setdefault(case["id"], {})[stage] = {"wire": wire}
            timings[(case["id"], stage)] = (started, finished, spec.get("method") or "GET")
    return timings


def match_h2_rows(cases_list, h2_rows, timings):
    matched = {}
    consumed = set()
    for case in cases_list:
        if case["transport"] != "h2":
            continue
        for stage in lib.SERVICES:
            started, finished, method = timings[(case["id"], stage)]
            for row in h2_rows[stage]:
                row_id = row.get("id")
                if row_id in consumed:
                    continue
                at = iso_to_epoch(row.get("at"))
                if at is None or at < started - 1 or at > finished + 10:
                    continue
                if row.get("method") != method:
                    continue
                consumed.add(row_id)
                matched[(case["id"], stage)] = row
                break
    return matched


def main():
    parser = argparse.ArgumentParser(description="Request smuggling and parser-differential harness")
    parser.add_argument("image", nargs="?", default=DEFAULT_IMAGE)
    parser.add_argument("--report", help="Write the full JSON report to this path")
    args = parser.parse_args()

    catalogue = cases.all_cases()
    with tempfile.TemporaryDirectory(prefix="aegis-smuggling-") as temp_name:
        temp = Path(temp_name)
        temp.chmod(0o755)
        stack = Stack(args.image, temp, "")
        try:
            stack.up()
            management = Management(stack.port("app", 9090), stack.bootstrap_secret)
            management.login()
            site_ids, baseline_id = configure(stack, management, temp)
            http_port = stack.port("app", 8080)
            https_port = stack.port("app", 8443)
            go_port = stack.port("upstream_go", 8000)
            direct_port = stack.port("upstream_go", 8002)
            node_port = stack.port("upstream_node", 8001)
            wait_routes(http_port, management, baseline_id, http_get)
            with contextlib.closing(urllib.request.urlopen(urllib.request.Request(
                    f"http://127.0.0.1:{go_port}/__control/reset", method="POST"), timeout=10)):
                pass
            with contextlib.closing(urllib.request.urlopen(urllib.request.Request(
                    f"http://127.0.0.1:{node_port}/__control/reset", method="POST"), timeout=10)):
                pass
            test_start = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            results = {}
            request_ids = []
            run_http_cases(catalogue, http_port, direct_port, results, request_ids)
            # Run HTTP/2 cases before reading receipts so access rows can be matched by time.
            time.sleep(1.2)
            h2_start = datetime.datetime.now(datetime.timezone.utc)
            timings = run_h2_cases(catalogue, https_port, results)

            go_receipts = fetch_receipts(go_port, "/__control/receipts")
            node_receipts = fetch_receipts(node_port, "/__control/receipts")
            nginx_lines = nginx_receipts(stack)
            rows_by_id = fetch_rows_for_ids(management, request_ids)
            start_for_rows = (h2_start - datetime.timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            h2_rows = match_h2_rows(catalogue, fetch_h2_rows(management, site_ids, start_for_rows), timings)

            report_cases = []
            mismatches = []
            for case in catalogue:
                case_id = case["id"]
                stages = {}
                for stage in lib.SERVICES:
                    wire = results[case_id][stage]["wire"]
                    if stage == "go":
                        receipts = [item for item in go_receipts if item.get("case") == case_id and (item.get("via") or "") == ""]
                    elif stage == "node":
                        receipts = [item for item in node_receipts if item.get("case") == case_id]
                    else:
                        receipts = [item for item in go_receipts if item.get("case") == case_id and item.get("via") == "nginx"]
                    logs = [item for item in nginx_lines if item.get("case") == case_id] if stage == "nginx" else []
                    if case["transport"] == "h2":
                        rows = [h2_rows[(case_id, stage)]] if (case_id, stage) in h2_rows else []
                    else:
                        rows = [rows_by_id[rid] for rid in response_request_ids(wire) if rid in rows_by_id]
                    stages[stage] = build_stage(case, stage, wire, receipts, logs, rows)
                reference = None
                if case["transport"] == "http1":
                    reference = [lib.canonical_request(item) for item in go_receipts if item.get("case") == case_id and item.get("via") == "direct"]
                outcome, details = lib.classify_case(case, stages, reference)
                matched = outcome == case["expected"]
                if not matched:
                    mismatches.append(case_id)
                report_cases.append({
                    "id": case_id,
                    "group": case["group"],
                    "name": case["name"],
                    "expected": case["expected"],
                    "outcome": outcome,
                    "matched": matched,
                    "severity": case.get("severity"),
                    "finding": case.get("finding"),
                    "details": details,
                    "stages": stages,
                })
                marker = "ok" if matched else "MISMATCH"
                print(f"{case_id:<34} {case['group']:<16} expect={case['expected']:<12} actual={outcome:<12} {marker}")
                for detail in details:
                    print(f"    {detail}")

            summary = {}
            for group in lib.GROUPS:
                group_cases = [item for item in report_cases if item["group"] == group]
                summary[group] = {
                    "total": len(group_cases),
                    "outcomes": {name: sum(1 for item in group_cases if item["outcome"] == name) for name in lib.OUTCOMES},
                }
            report = {"image": args.image, "case_count": len(report_cases), "summary": summary, "mismatches": mismatches, "cases": report_cases}
            if args.report:
                Path(args.report).write_text(json.dumps(report, indent=2) + "\n")
            print(f"cases={len(report_cases)} mismatches={len(mismatches)} " + " ".join(f"{group}={summary[group]['total']}" for group in lib.GROUPS))
            if mismatches:
                print("MISMATCHED CASES: " + ", ".join(mismatches), file=sys.stderr)
                return 1
            return 0
        except BaseException:
            print(stack.dc("logs", "--no-color", "--tail", "40", "app", check=False).stdout, file=sys.stderr)
            raise
        finally:
            stack.down()


if __name__ == "__main__":
    sys.exit(main())
