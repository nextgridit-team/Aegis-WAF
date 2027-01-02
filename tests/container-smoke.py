#!/usr/bin/env python3
"""Build first: docker build -t aegis-waf:verification .

Run: python3 tests/container-smoke.py [image]
Creates an isolated Compose project with random localhost ports, fresh secrets,
and a disposable PostgreSQL volume. Removes only its own project on exit.
"""
import contextlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import acme_directory
import dashboard_assets
import image_capabilities
import test_networks

ROOT = Path(__file__).resolve().parents[1]


def _parse_arguments(arguments):
    """Return the image tag and optional capability file from the command line."""
    image = "aegis-waf:verification"
    capabilities_path = os.environ.get("AEGIS_IMAGE_CAPABILITIES", "")
    index = 0
    while index < len(arguments):
        if arguments[index] == "--capabilities":
            if index + 1 >= len(arguments):
                raise SystemExit("--capabilities requires a file path")
            capabilities_path = arguments[index + 1]
            index += 2
        else:
            image = arguments[index]
            index += 1
    return image, capabilities_path


IMAGE, CAPABILITIES_PATH = _parse_arguments(sys.argv[1:])
capabilities = (image_capabilities.normalize_capabilities(
    image_capabilities.load_capabilities(Path(CAPABILITIES_PATH)))
    if CAPABILITIES_PATH else None)
LEFT_OUT = []


def omit(part, reason):
    """Record and print a part left out because the image does not support it."""
    LEFT_OUT.append({"part": part, "reason": reason})
    print(f"LEFT OUT: {part} — {reason}", flush=True)


PROJECT = "aegis-verify-" + secrets.token_hex(4)


def run(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {args[0]} {args[1]}\n{result.stderr}")
    return result


def eventually(fn, seconds=120):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except (AssertionError, OSError, urllib.error.URLError, RuntimeError) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError("Timed out waiting for test condition") from last


with tempfile.TemporaryDirectory(prefix="aegis-container-") as temp:
    temp = Path(temp)
    (temp / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", temp / "scripts/bootstrap-secrets.py")
    run(sys.executable, str(temp / "scripts/bootstrap-secrets.py"))
    secret_dir = temp / "secrets"
    cache_dir = temp / "snapshot-cache"
    cache_dir.mkdir()
    cache_dir.chmod(0o777)
    override = {
        "services": {
            "app": {"image": IMAGE, "pull_policy": "never"},
            "app_alt": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"}, "image": IMAGE, "pull_policy": "never", "user": "23456:23456"},
            "app_tls": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"}, "image": IMAGE, "pull_policy": "never", "user": "23458:23458", "profiles": ["tls"], "environment": {"MANAGEMENT_TLS": "true"}},
            "app_cached": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"}, "image": IMAGE, "pull_policy": "never", "user": "23459:23459", "profiles": ["cache"], "environment": {"SNAPSHOT_CACHE_FILE": "/var/cache/aegis/snapshot.bin"}, "volumes": [f"{cache_dir}:/var/cache/aegis"]},
            "app_fresh": {"extends": {"file": str(ROOT / "compose.yaml"), "service": "app"}, "image": IMAGE, "pull_policy": "never", "user": "23457:23457", "profiles": ["fresh"]},
            "upstream": {
                "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001", "entrypoint": ["node"],
                "command": ["-e", "require('http').createServer((req,res)=>{req.resume();req.on('end',()=>res.end('container verified upstream'))}).listen(8000,'0.0.0.0')"],
                "ports": ["127.0.0.1:0:8000"],
                "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "healthcheck": {"test": ["CMD", "node", "-e", "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"], "interval": "2s", "timeout": "3s", "retries": 30},
            },
        },
        "secrets": {name: {"file": str(secret_dir / name)} for name in
                    ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
    }
    if os.environ.get("AEGIS_COMPARE_PROXIES") == "1":
        haproxy_config = temp / "haproxy.cfg"
        haproxy_config.write_text("global\n  maxconn 4096\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\nfrontend ingress\n  bind :8080\n  default_backend origin\nbackend origin\n  server upstream upstream:8000\n")
        nginx_config = temp / "nginx.conf"
        nginx_config.write_text("worker_processes auto;\npid /tmp/nginx.pid;\nerror_log /dev/stderr warn;\nevents { worker_connections 4096; }\nhttp {\n access_log off;\n client_body_temp_path /tmp/client_temp; proxy_temp_path /tmp/proxy_temp;\n fastcgi_temp_path /tmp/fastcgi_temp; uwsgi_temp_path /tmp/uwsgi_temp; scgi_temp_path /tmp/scgi_temp;\n upstream origin { server upstream:8000; keepalive 32; }\n server { listen 8080; location / { proxy_pass http://origin; proxy_http_version 1.1; proxy_set_header Connection \"\"; proxy_set_header Host $http_host; proxy_buffering off; proxy_request_buffering off; } }\n}\n")
        for file in (haproxy_config, nginx_config):
            file.chmod(0o644)
        for service, image, entrypoint, command, config, target in (
            ("reference_haproxy", "haproxy:3.2-alpine", ["haproxy"], ["-W", "-db", "-f", "/etc/haproxy/haproxy.cfg"], haproxy_config, "/etc/haproxy/haproxy.cfg"),
            ("reference_nginx", "nginx:stable-alpine", ["nginx"], ["-g", "daemon off;"], nginx_config, "/etc/nginx/nginx.conf"),
        ):
            override["services"][service] = {"image": image, "profiles": ["reference"], "entrypoint": entrypoint, "command": command, "user": "10001:10001", "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "tmpfs": ["/tmp:rw,noexec,nosuid,size=16m,mode=1777"], "ports": ["127.0.0.1:0:8080"], "volumes": [f"{config}:{target}:ro"], "depends_on": {"upstream": {"condition": "service_healthy"}}}
    overlay = temp / "override.json"
    overlay.write_text(json.dumps(override))
    network = test_networks.ComposeNetwork(PROJECT, temp)
    env_old = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
    for key in env_old:
        os.environ[key] = "127.0.0.1:0"
    compose = ["docker", "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
               "-f", str(network.path)]

    def dc(*args, **kw):
        if args and args[0] == "up":
            return network.retry(lambda: run(*compose, *args, **kw))
        return run(*compose, *args, **kw)

    def container(service):
        return dc("ps", "-a", "-q", service).stdout.strip()

    def port(service, internal):
        value = dc("port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), "Test port is not bound to localhost"
        return int(value.rsplit(":", 1)[1])

    def check_dashboard(service):
        port_number = port(service, 9090)
        if capabilities is not None:
            layout = capabilities.get("dashboard_layout")
        else:
            page = dashboard_assets.fetch_console_asset(port_number, "/").decode("utf-8", "replace")
            layout = dashboard_assets.page_layout(page)
        if layout == "hashed":
            dashboard_assets.check_served_dashboard(port_number)
            print("PASS: management console serves the built dashboard and the image contains no placeholder", flush=True)
        elif layout == "flat":
            omit("dashboard_hashed_layout_check",
                 "the image serves the older flat /app.js and /style.css layout, not the content-hashed layout")
        else:
            dashboard_assets.check_served_dashboard(port_number)
        scan = run("docker", "exec", container(service), "grep", "-q", dashboard_assets.PLACEHOLDER_MARKER, "/usr/local/bin/aegis-waf", check=False)
        assert scan.returncode == 1, "the release image embeds or cannot be checked for the dashboard placeholder"
        if layout == "flat":
            print("PASS: the release image contains no dashboard placeholder", flush=True)

    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    csrf = ""

    def api(service, path, method="GET", body=None, expected=200):
        req = urllib.request.Request(f"http://127.0.0.1:{port(service, 9090)}{path}",
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": csrf})
        try:
            response = client.open(req, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = json.loads(response.read())
            if response.status != expected:
                raise AssertionError(acme_directory.api_failure(path, response.status, expected, data))
            return data

    def try_api(service, path, method="GET", body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{port(service, 9090)}{path}",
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

    def stdout_events(service):
        output = run("docker", "logs", container(service))
        events = [json.loads(line) for line in output.stdout.splitlines() if line.strip()]
        assert all(isinstance(event, dict) and "level" in event for event in events)
        assert "PRIVATE KEY" not in output.stdout and password not in output.stdout
        return events

    def public(service, tls=False):
        published = port(service, 8443 if tls else 8080)
        if tls:
            conn = http.client.HTTPSConnection("container.example.com", published,
                context=ssl._create_unverified_context(), timeout=5)
            conn._create_connection = lambda *args, **kw: socket.create_connection(("127.0.0.1", published), timeout=5)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", published, timeout=5)
        with contextlib.closing(conn):
            conn.request("GET", "/", headers={"Host": "container.example.com"})
            res = conn.getresponse()
            assert res.status == 200, f"Public listener returned {res.status}"
            assert res.read() == b"container verified upstream"

    try:
        dc("config", "--quiet")
        dc("up", "--no-build", "--wait", "--wait-timeout", "120", "db", "upstream", "app", "app_alt")
        check_dashboard("app")
        for service, uid in (("app", "10001"), ("app_alt", "23456")):
            cid = container(service)
            data = json.loads(run("docker", "inspect", cid).stdout)[0]
            host = data["HostConfig"]
            assert host["ReadonlyRootfs"] and not host["Privileged"]
            assert host["CapDrop"] == ["ALL"]
            assert host["NetworkMode"] != "host"
            assert any(v.startswith("no-new-privileges") for v in host["SecurityOpt"])
            assert not any(m["Destination"] == "/var/run/docker.sock" or m["Type"] == "volume" for m in data["Mounts"])
            assert run("docker", "exec", cid, "id", "-u").stdout.strip() == uid
            run("docker", "exec", cid, "sh", "-c", "test -r /run/secrets/encryption_key && test -r /etc/ssl/certs/ca-certificates.crt && test -w /tmp && touch /tmp/probe && rm /tmp/probe")
            probe = run("docker", "exec", cid, "touch", "/etc/aegis-write-probe", check=False)
            assert probe.returncode != 0 and "Read-only file system" in probe.stderr
            run("docker", "exec", cid, "aegis-waf", "healthcheck")
        print("PASS: image healthchecks, UID 10001 and arbitrary UID 23456, read-only root, writable tmpfs, CA/secret readability, no capabilities/privilege/socket/persistent app volume", flush=True)
        password = secrets.token_urlsafe(32)
        api("app", "/api/setup", "POST", {"username": "container-admin", "password": password,
            "secret": (secret_dir / "bootstrap_secret").read_text().strip()}, 201)
        csrf = api("app", "/api/login", "POST", {"username": "container-admin", "password": password})["csrf"]
        api("app_alt", "/api/me")
        retention = api("app", "/api/log-settings")
        assert retention["retention_hours"] == 24
        api("app", "/api/log-settings", "PUT", {"retention_hours": 12, "revision": retention["revision"]})
        assert api("app_alt", "/api/log-settings")["retention_hours"] == 12
        api("app_alt", "/api/log-settings", "PUT", {"retention_hours": 6, "revision": retention["revision"] + 1})
        chain, key = temp / "chain.pem", temp / "key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(chain), "-days", "90", "-subj", "/CN=container.example.com",
            "-addext", "subjectAltName=DNS:container.example.com,DNS:contract.container.example.com", "-addext", "basicConstraints=critical,CA:FALSE")
        cert_id = api("app", "/api/certificates", "POST", {"name": "Container verification",
            "chain_pem": chain.read_text(), "private_key_pem": key.read_text()})["id"]
        site_id = api("app", "/api/sites", "POST", {"name": "Container verification", "hostnames": ["container.example.com"],
            "upstream": "http://upstream:8000", "certificate_id": cert_id, "redirect_https": False,
            "preserve_host": True, "enabled": True})["id"]
        for service in ("app", "app_alt"):
            eventually(lambda: public(service, True))
            public(service)
        assert "key_cipher" not in json.dumps(api("app_alt", "/api/certificates"))
        assert "PRIVATE KEY" not in json.dumps(api("app_alt", "/api/certificates"))
        terms = acme_directory.fetch_staging_terms(lambda path: api("app", path))
        assert terms["terms_url"].startswith("https://")
        print("PASS: setup, cross-replica sessions, encrypted certificate upload, cached HTTP/TLS routing on both replicas, private-key readback exclusion, ACME staging directory connectivity with packaged CAs", flush=True)
        def logging_coverage():
            events = stdout_events("app") + stdout_events("app_alt")
            requests = [event for event in events if event.get("event") == "http_access"]
            assert len(requests) >= 4
            assert all(event["request_id"] and event["site_name"] == "Container verification" and event["matched_payload"] is None for event in requests)
            audits = [event for event in events if event.get("event") == "admin_audit"]
            assert any(event["action"] == "logging.retention.updated" for event in audits)
            assert all(event["event_id"] and event["timestamp"] and event["actor"] for event in audits)
        eventually(logging_coverage)
        print("PASS: ordinary access and committed audit JSON in Docker stdout; no credentials/private keys; retention settings shared across replicas", flush=True)
        if os.environ.get("AEGIS_BENCHMARK_REPORT"):
            import importlib.util
            import platform
            module_spec = importlib.util.spec_from_file_location("latency_benchmark", ROOT / "tests/latency-benchmark.py")
            benchmark = importlib.util.module_from_spec(module_spec)
            module_spec.loader.exec_module(benchmark)
            loadgen = temp / "aegis-loadgen"
            built = benchmark.build_loadgen(ROOT, loadgen)
            if not built.status:
                raise RuntimeError(built.error)
            order = benchmark.parse_phase_order(os.environ.get("AEGIS_BENCHMARK_PHASE_ORDER"))
            if not order.status:
                raise RuntimeError(order.error)
            repeats = benchmark.parse_repeats(os.environ.get("AEGIS_BENCHMARK_REPEATS"))
            if not repeats.status:
                raise RuntimeError(repeats.error)
            report = {
                "image": IMAGE,
                "workload": "HTTP/1.1 keep-alive requests for the four normal request shapes; Go load generator, local closed-loop client and Docker ports",
                "client": "tests/loadgen (Go HTTP/1.1 keep-alive)",
                "request_types": list(benchmark.WORKLOADS),
                "phase_order": order.output,
                "repeats": repeats.output,
                "phases": [],
            }
            phase_records = report["phases"]

            def measure_phase(name, service, listener, host="container.example.com", repeat_index=0):
                config = benchmark.MeasureConfig(loadgen, port(service, listener), host,
                    benchmark.WORKLOADS, benchmark.DEFAULT_REQUESTS, benchmark.DEFAULT_CONCURRENCY)
                measured = benchmark.measure_phase(config)
                if not measured.status:
                    raise RuntimeError(measured.error)
                phase_records.append({"name": name, "repeat": repeat_index, "workloads": measured.output})

            if os.environ.get("AEGIS_COMPARE_PROXIES") == "1":
                dc("up", "--no-build", "-d", "reference_haproxy", "reference_nginx")
                for service in ("reference_haproxy", "reference_nginx"):
                    def warm_proxy(service=service):
                        warm_config = benchmark.MeasureConfig(loadgen, port(service, 8080), "container.example.com",
                            ("tiny_get",), 16, 1)
                        warm = benchmark.measure_phase(warm_config)
                        if not warm.status:
                            raise RuntimeError(warm.error)
                    eventually(warm_proxy)
                    measure_phase(service, service, 8080)
                    info = json.loads(run("docker", "inspect", container(service)).stdout)[0]
                    report.setdefault("reference_images", {})[service] = {"tag": info["Config"]["Image"], "image_id": info["Image"]}
            measure_phase("direct_upstream", "upstream", 8000)
            measure_phase("gateway_0_rules", "app", 8080)
            installed = 0
            for count in (10, 100):
                for n in range(installed, count):
                    rule = api("app", "/api/rules", "POST", {"schema_version": 1, "name": f"Benchmark {n}", "scope": {"site_id": site_id}, "all": [{"field": "path", "op": "equals", "value": f"/never-match-{n}"}], "action": "observe", "ttl_seconds": 3600})["id"]
                    api("app", f"/api/rules/{rule}/activate", "POST", {"action": "observe", "ttl_seconds": 3600})
                installed = count
                time.sleep(2.5)
                measure_phase(f"gateway_{count}_rules", "app", 8080)
            if capabilities is not None:
                enforcement_supported = bool(capabilities.get("api_contract_enforcement"))
            else:
                enforcement_supported = try_api(
                    "app", f"/api/sites/{site_id}/api-contract/enforcement")[0] == 200
            applications = [{"site_id": site_id, "source_cidrs": [], "priority": 10000}]
            contract_site_id = 0
            if enforcement_supported:
                contract_site_id = api("app", "/api/sites", "POST", {
                    "name": "Container benchmark contract", "hostnames": ["contract.container.example.com"],
                    "upstream": "http://upstream:8000", "certificate_id": cert_id, "redirect_https": False,
                    "preserve_host": True, "enabled": True})["id"]
                applications.append({"site_id": contract_site_id, "source_cidrs": [], "priority": 10000})
            else:
                omit("gateway_contract_observe",
                     "the image does not support the API contract enforcement switch")
                omit("gateway_contract_enforce",
                     "the image does not support the API contract enforcement switch")
            baseline = next(policy for policy in api("app", "/api/policies") if policy["built_in"])
            api("app", f"/api/policies/{baseline['id']}", "PUT", {"spec": baseline["spec"], "revision": baseline["revision"],
                "applications": applications})
            def crs_canary(service="app", host="container.example.com"):
                connection = http.client.HTTPConnection("127.0.0.1", port(service, 8080), timeout=5)
                try:
                    connection.request("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", headers={"Host": host, "User-Agent": "Aegis-benchmark", "Accept": "text/plain"})
                    response = connection.getresponse(); response.read()
                    assert response.status == 403, "CRS baseline is not yet actively blocking the attack canary"
                finally:
                    connection.close()
            for service in ("app", "app_alt"):
                for host in (["container.example.com"]
                             + (["contract.container.example.com"] if enforcement_supported else [])):
                    eventually(lambda service=service, host=host: crs_canary(service, host))
            report["crs_policy"] = baseline["spec"]["managed_signatures"]
            contract = {
                "openapi": "3.0.3",
                "info": {"title": "Container benchmark", "version": "1"},
                "paths": {
                    "/healthy": {"get": {"parameters": [{"name": "Accept", "in": "header", "schema": {"type": "string", "enum": ["text/plain"]}}], "responses": {"200": {"description": "OK"}}}},
                    "/products": {"get": {
                        "parameters": [
                            {"name": "q", "in": "query", "schema": {"type": "string", "minLength": 1, "maxLength": 64}},
                            {"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 1000}},
                            {"name": "sort", "in": "query", "schema": {"type": "string", "enum": ["price", "name", "rating"]}},
                        ],
                        "responses": {"200": {"description": "OK"}}}},
                    "/login": {"post": {
                        "requestBody": {"required": True, "content": {"application/x-www-form-urlencoded": {"schema": {
                            "type": "object", "additionalProperties": False, "required": ["username", "password"],
                            "properties": {
                                "username": {"type": "string", "format": "email", "maxLength": 254},
                                "password": {"type": "string", "minLength": 8, "maxLength": 128},
                                "remember": {"type": "string", "enum": ["on", "off"]},
                            }}}}},
                        "responses": {"200": {"description": "OK"}}}},
                    "/api/orders": {"post": {
                        "requestBody": {"required": True, "content": {"application/json": {"schema": {
                            "type": "object", "additionalProperties": False,
                            "required": ["order_id", "reference", "customer", "items", "shipping", "payment"],
                            "properties": {
                                "order_id": {"type": "string", "minLength": 1, "maxLength": 32},
                                "reference": {"type": "string", "minLength": 1, "maxLength": 32},
                                "customer": {"type": "object", "additionalProperties": False,
                                    "required": ["name", "email"],
                                    "properties": {"name": {"type": "string", "maxLength": 120}, "email": {"type": "string", "format": "email", "maxLength": 254}}},
                                "items": {"type": "array", "minItems": 1, "maxItems": 20, "items": {"type": "object", "additionalProperties": False,
                                    "required": ["sku", "qty", "price"],
                                    "properties": {"sku": {"type": "string", "maxLength": 32}, "qty": {"type": "integer", "minimum": 1}, "price": {"type": "number", "minimum": 0}}}},
                                "shipping": {"type": "object", "additionalProperties": False,
                                    "required": ["city", "country", "note"],
                                    "properties": {"city": {"type": "string", "maxLength": 120}, "country": {"type": "string", "maxLength": 2}, "note": {"type": "string", "maxLength": 200}}},
                                "payment": {"type": "string", "enum": ["invoice", "card", "transfer"]},
                            }}}}},
                        "responses": {"200": {"description": "OK"}}}},
                },
            }
            if enforcement_supported:
                api("app", f"/api/sites/{contract_site_id}/api-contract", "POST", {"document": contract}, 201)
                time.sleep(2.5)
            def contract_probe_status(service="app"):
                connection = http.client.HTTPConnection("127.0.0.1", port(service, 8080), timeout=5)
                try:
                    connection.request("GET", "/not-declared", headers={"Host": "contract.container.example.com", "User-Agent": "Aegis-benchmark", "Accept": "text/plain"})
                    response = connection.getresponse(); response.read()
                    return response.status
                finally:
                    connection.close()
            def expect_status(got, want):
                assert got == want, f"API contract probe returned {got}, want {want}"
            def set_contract_enforcement(mode, expected_status):
                settings = api("app", f"/api/sites/{contract_site_id}/api-contract/enforcement")
                if settings["schema_violations"] != mode or settings["undeclared_endpoints"] != mode:
                    api("app", f"/api/sites/{contract_site_id}/api-contract/enforcement", "PUT", {
                        "revision": settings["revision"], "schema_violations": mode,
                        "undeclared_endpoints": mode, "exceptions": []})
                    time.sleep(2.5)
                eventually(lambda: expect_status(contract_probe_status(), expected_status), seconds=30)
            for repeat_index in range(repeats.output):
                for phase_name in order.output:
                    if phase_name in ("gateway_contract_observe", "gateway_contract_enforce") \
                            and not enforcement_supported:
                        continue
                    if phase_name == "gateway_crs_baseline":
                        measure_phase("gateway_crs_baseline", "app", 8080, "container.example.com", repeat_index)
                    elif phase_name == "gateway_contract_observe":
                        set_contract_enforcement("observe", 200)
                        measure_phase("gateway_contract_observe", "app", 8080, "contract.container.example.com", repeat_index)
                    elif phase_name == "gateway_contract_enforce":
                        set_contract_enforcement("block", 403)
                        measure_phase("gateway_contract_enforce", "app", 8080, "contract.container.example.com", repeat_index)
            report["phases"] = benchmark.attach_client_limits(report["phases"])
            image_info = json.loads(run("docker", "image", "inspect", IMAGE).stdout)[0]
            report["image_id"] = image_info["Id"]
            report["source_revision"] = image_info["Config"].get("Labels", {}).get("org.opencontainers.image.revision", "local working tree")
            cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")), platform.machine())
            report["host"] = {"cpu_model": cpu, "available_cpus": len(os.sched_getaffinity(0)), "platform": platform.platform()}
            def security_schema():
                lines = run("docker", "logs", container("app")).stdout.splitlines()
                events = [json.loads(line) for line in lines if line.startswith("{")]
                blocks = [event for event in events if event.get("event") == "waf_block"]
                assert blocks, "missing real CRS block stdout event"
                for event in blocks:
                    assert all(key in event for key in ("schema_version", "timestamp", "client_ip", "rule_triggered", "matched_payload", "action"))
                    assert event["action"] == "blocked" and event["matched_payload"] is None and event["rule_triggered"]
            eventually(security_schema)
            report["status_after_load"] = api("app", "/api/status")
            report["left_out"] = list(LEFT_OUT)
            if capabilities is not None:
                report["capabilities"] = capabilities
            Path(os.environ["AEGIS_BENCHMARK_REPORT"]).write_text(json.dumps(report, indent=2) + "\n")
            print(benchmark.format_table(report["phases"]), flush=True)
            print("PASS: latency benchmark written to " + os.environ["AEGIS_BENCHMARK_REPORT"], flush=True)
            # Restore the fixture's original assignment before testing recovery;
            # outage probes deliberately omit browser headers and are not load tests.
            current = next(policy for policy in api("app", "/api/policies") if policy["id"] == baseline["id"])
            api("app", f"/api/policies/{baseline['id']}", "PUT", {"spec": current["spec"], "revision": current["revision"], "applications": []})
            time.sleep(2.5)
        dc("up", "--no-build", "--no-deps", "--wait", "--wait-timeout", "120", "app_cached")
        eventually(lambda: api("app_cached", "/readyz"))
        assert (cache_dir / "snapshot.bin").exists(), "Recovery snapshot was not written"
        dc("stop", "app_cached")
        outage_counts = {service: sum(event.get("event") == "http_access" for event in stdout_events(service)) for service in ("app", "app_alt")}
        dc("stop", "db")
        time.sleep(3)
        for service in ("app", "app_alt"):
            public(service)
            public(service, True)
            api(service, "/readyz")
        api("app", "/api/sites", "POST", {}, 503)
        def outage_stdout():
            for service, count in outage_counts.items():
                assert sum(event.get("event") == "http_access" for event in stdout_events(service)) >= count + 2
        eventually(outage_stdout, seconds=10)
        print("PASS: both replicas continue emitting request JSON while PostgreSQL is stopped", flush=True)
        dc("up", "--no-build", "--no-deps", "-d", "app_fresh")
        eventually(lambda: api("app_fresh", "/livez"))
        api("app_fresh", "/readyz", expected=503)
        dc("up", "--no-build", "--no-deps", "-d", "app_cached")
        eventually(lambda: api("app_cached", "/readyz"))
        public("app_cached")
        public("app_cached", True)
        api("app_cached", "/api/me", expected=503)
        print("PASS: optional sealed cache restores HTTP/TLS on restart during database outage; sessions still require PostgreSQL", flush=True)
        dc("start", "db")
        eventually(lambda: api("app_fresh", "/readyz"))
        eventually(lambda: public("app_fresh", True))
        api("app_alt", "/api/me")
        print("PASS: database outage preserves loaded HTTP/TLS routes, writes fail accurately, fresh replica stays unready and recovers", flush=True)
        dc("restart", "app")
        eventually(lambda: api("app", "/readyz"))
        public("app", True)
        api("app", "/api/me")
        dc("stop", "app", "app_alt", "app_fresh", "app_cached")
        for service in ("app", "app_alt", "app_fresh", "app_cached"):
            data = json.loads(run("docker", "inspect", container(service)).stdout)[0]
            assert data["State"]["ExitCode"] == 0 and not data["State"]["OOMKilled"]
        print("PASS: restart reloads certificate/configuration/sessions from PostgreSQL; all replicas shut down gracefully", flush=True)
        # Enable direct HTTPS on a new replica, reusing the stored certificate.
        dc("up", "--no-build", "--wait", "--wait-timeout", "120", "app_tls")
        run("docker", "exec", container("app_tls"), "aegis-waf", "healthcheck")
        tls_port = port("app_tls", 9090)
        trust = ssl.create_default_context(cadata=chain.read_text())
        def tls_request(path, method="GET", body=None, cookie="", token=""):
            conn = http.client.HTTPSConnection("container.example.com", tls_port, context=trust, timeout=10)
            conn._create_connection = lambda *args, **kw: socket.create_connection(("127.0.0.1", tls_port), timeout=10)
            with contextlib.closing(conn):
                headers = {"Content-Type":"application/json", "X-Requested-With":"aegis-waf", "Cookie":cookie, "X-CSRF-Token":token}
                conn.request(method,path,body=None if body is None else json.dumps(body).encode(),headers=headers)
                response = conn.getresponse()
                return response.status, dict(response.getheaders()), json.loads(response.read())
        status, headers, data = tls_request("/api/login","POST",{"username":"container-admin","password":password})
        assert status == 200
        cookie_header = headers["Set-Cookie"]
        assert "Secure" in cookie_header and "HttpOnly" in cookie_header and "SameSite=Strict" in cookie_header
        cookie = cookie_header.split(";",1)[0]
        assert tls_request("/api/me",cookie=cookie)[0] == 200
        assert tls_request("/api/logout","POST",{},cookie,data["csrf"])[0] == 200
        assert tls_request("/api/me",cookie=cookie)[0] == 401
        dc("stop", "app_tls")
        final_events = stdout_events("app_tls")
        assert any(event.get("event") == "admin_audit" and event.get("action") == "logout" for event in final_events), "logout audit was not flushed before clean exit"
        print("PASS: direct management HTTPS, stored certificate trust/hostname validation, arbitrary UID, native HTTPS healthcheck, Secure cookie login/session/logout",flush=True)

    except BaseException:
        print(dc("logs", "--no-color", "--tail", "30", "app", "app_alt", "app_fresh", "app_cached", check=False).stdout, file=sys.stderr)
        raise
    finally:
        try:
            dc("--profile", "fresh", "--profile", "tls", "--profile", "cache", "--profile", "reference", "down", "--volumes", "--remove-orphans", check=False)
        finally:
            test_networks.cleanup_project(PROJECT)
            for name, value in env_old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
