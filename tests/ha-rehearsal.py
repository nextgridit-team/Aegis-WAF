#!/usr/bin/env python3
"""Rehearse the high-availability reference topology and record measurements.

This is the executable half of docs/high-availability.md. It starts the
reference Compose topology from compose.ha.yaml -- two Aegis replicas behind a
TCP pass-through HAProxy, one PostgreSQL, one Redis counter store and a
fixture origin -- in a throwaway Compose project on loopback-published random
ports, then runs the failures the guide promises a behaviour for:

  baseline      both replicas serve, shared counters are active, status
                distribution and configuration propagation are measured
  replica_loss  kill one replica under load, then restart it
  postgres_loss stop PostgreSQL while traffic flows, then probe readiness,
                administration and enforcement during the outage
  cold_start    restart a replica while PostgreSQL is still down
  restore       start PostgreSQL again and time every recovery
  counter_loss  stop Redis while a shared flood-control policy enforces

For each scenario the report records traffic impact, readiness, configuration
staleness, logging loss and recovery time.

Only *.example hostnames are used; the only origin is a fixture container on
the project network; every container, network and volume the run creates is
removed on exit. Requires Docker Compose, python3 and openssl, and the images
named in FIXTURE_IMAGES (python:3.13-alpine, haproxy:3.2-alpine) plus the
Aegis image are checked before anything starts.

Usage:
  python3 tests/ha-rehearsal.py [--image REF] [--report PATH]

The default image is aegis-waf:ha-rehearsal; build it with
`docker build -t aegis-waf:ha-rehearsal .` and pull the fixture images with
`docker pull python:3.13-alpine haproxy:3.2-alpine`.
"""
import argparse
import contextlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
HOST = "ha.example.com"
PLAIN_HOST = "ha-plain.example.com"
UPSTREAM_BODY = "ha rehearsal upstream"
POLICY_NAME = "HA rehearsal flood"
ADMIN_USER = "ha-admin"
TRAFFIC_INTERVAL = 0.1
REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
REPLICAS = ("app_a", "app_b")
# Images the Compose override marks pull_policy "never"; the host must already
# hold them or `compose up` fails with an image-not-present error.
FIXTURE_IMAGES = {"python:3.13-alpine": "fixture origin", "haproxy:3.2-alpine": "load balancer"}
DEFAULT_PROTECTION = {
    "bot_challenge": {"enabled": False, "score_threshold": 60, "clearance_minutes": 30,
                      "risk_requests_per_second": 25, "risk_burst": 50, "verified_crawler_mode": "off"},
    "trusted_addresses": {"object_ids": [], "group_ids": []},
    "flood_exempt_addresses": {"object_ids": [], "group_ids": []},
    "bot_exempt_addresses": {"object_ids": [], "group_ids": []},
    "mode": "off", "requests_per_second": 20, "burst": 60,
    "site_requests_per_second": 1000, "site_burst": 2000,
    "bot_mode": "off", "block_empty_user_agent": False,
    "trusted_proxies": [], "client_ip_header": "x-forwarded-for",
    "flood_exempt_cidrs": [], "bot_exempt_cidrs": [],
}


def utcnow():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run(*args, check=True, env=None):
    result = subprocess.run(args, text=True, capture_output=True, env=env)
    if check and result.returncode:
        tail = " | ".join(line for line in result.stderr.strip().splitlines()[-2:])
        raise RuntimeError(f"Command failed: {args[0]} {args[1] if len(args) > 1 else ''}: {tail}")
    return result


def eventually(fn, seconds=120, interval=0.25):
    """Retry `fn` until it raises nothing and returns a truthy value."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
            last = AssertionError("condition returned a false value")
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError, http.client.HTTPException) as error:
            last = error
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for condition: {last}") from last


def status_of(url, method="GET", body=None, seconds=10):
    """HTTP status from an anonymous client; 0 when nothing answered."""
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method,
                                 headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf"})
    try:
        with urllib.request.urlopen(req, timeout=seconds) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except (OSError, urllib.error.URLError, http.client.HTTPException):
        return 0


def summarize(results, interval=TRAFFIC_INTERVAL):
    """Traffic impact of one measurement window: counts and the failure span."""
    counts = {}
    bad = []
    for row in results:
        key = str(row["status"]) if row["status"] else "error"
        counts[key] = counts.get(key, 0) + 1
        if row["status"] != 200:
            bad.append(row)
    first = round(bad[0]["at"], 2) if bad else None
    last = round(bad[-1]["at"], 2) if bad else None
    return {"requests": len(results), "statuses": counts, "failed": len(bad),
            "first_failure_at_seconds": first, "last_failure_at_seconds": last,
            "failure_window_seconds": round(last - first + interval, 2) if bad else 0.0}


def statuses_since(results, since):
    """Status counts for the rows at or after `since` (seconds from the window start)."""
    counts = {}
    for row in results:
        if row["at"] >= since:
            key = str(row["status"]) if row["status"] else "error"
            counts[key] = counts.get(key, 0) + 1
    return counts


def first_line(text):
    text = (text or "").strip()
    return text.splitlines()[0][:300] if text else ""


class HaRehearsal:
    def __init__(self, args):
        self.args = args
        self.checks = []
        self.records = {}
        self.started = utcnow()
        self.temp = Path(tempfile.mkdtemp(prefix="aegis-ha-"))
        self.projects = []
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.password = secrets.token_urlsafe(32)
        self.last_probe_error = ""

    # -- bookkeeping -----------------------------------------------------
    def check(self, name, ok, detail=""):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" -- {detail}" if detail else ""), flush=True)

    def require(self, name, condition, detail=""):
        self.check(name, condition, detail)
        if not condition:
            raise AssertionError(f"{name}: {detail}")

    def record(self, scenario, **values):
        self.records.setdefault(scenario, {}).update(values)

    # -- compose ---------------------------------------------------------
    def project(self, name):
        project = f"aegis-ha-{name}-{secrets.token_hex(3)}"
        self.projects.append(project)
        return project

    def compose(self, *args, check=True):
        return run("docker", "compose", "-p", self.project_name, "-f", str(ROOT / "compose.yaml"),
                   "-f", str(ROOT / "compose.redis.yaml"), "-f", str(ROOT / "compose.ha.yaml"),
                   "-f", str(self.override), *args, check=check, env=self.env)

    def docker(self, *args, check=True):
        return run("docker", *args, check=check)

    def container(self, service):
        return self.compose("ps", "-a", "-q", service).stdout.strip()

    def port(self, service, internal):
        value = self.compose("port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), f"port not host-local: {value}"
        return int(value.rsplit(":", 1)[1])

    def refresh_ports(self, service):
        """Re-read a restarted replica's published port: Docker reassigns a port-0 binding on start."""
        self.ports[service] = self.port(service, 9090)

    def psql(self, sql):
        return self.docker("exec", self.container("db"), "psql", "-U", "aegis_waf", "-d", "aegis_waf",
                           "-tAc", sql).stdout.strip()

    def free_subnet(self):
        """A /24 in a private range that overlaps no Docker network on this host.

        Docker's default address pool can be exhausted when other projects
        hold many bridge networks, so the rehearsal network states its subnet.
        """
        used = []
        ids = self.docker("network", "ls", "-q").stdout.split()
        if ids:
            for network in json.loads(self.docker("network", "inspect", *ids).stdout):
                for config in (network.get("IPAM") or {}).get("Config") or []:
                    if config.get("Subnet"):
                        used.append(ipaddress.ip_network(config["Subnet"], strict=False))
        for base in ("172.30", "10.250"):
            for octet in range(1, 250):
                candidate = ipaddress.ip_network(f"{base}.{octet}.0/24")
                if not any(candidate.overlaps(network) for network in used):
                    return str(candidate)
        raise RuntimeError("no free private /24 subnet for the rehearsal network")

    def override_for(self, secret_dir):
        upstream = {
            "image": "python:3.13-alpine", "pull_policy": "never", "user": "10001:10001",
            "entrypoint": ["python3"],
            "command": ["-c",
                        "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n"
                        "    def do_GET(self):\n        body=b'" + UPSTREAM_BODY + "'\n"
                        "        self.send_response(200)\n        self.send_header('Content-Length',str(len(body)))\n"
                        "        self.end_headers()\n        self.wfile.write(body)\n"
                        "    def log_message(self,*a):\n        pass\n"
                        "http.server.HTTPServer(('0.0.0.0',8000),H).serve_forever()"],
            "ports": ["127.0.0.1:0:8000"], "read_only": True,
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
            "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }
        # The balancer runs as an unprivileged user, so its configuration must
        # be readable regardless of the checkout's file permissions.
        config = self.temp / "haproxy.cfg"
        shutil.copyfile(ROOT / "deploy" / "haproxy.cfg", config)
        config.chmod(0o444)
        overlay = {
            "services": {
                "app_a": {"image": self.args.image, "pull_policy": "never"},
                "app_b": {"image": self.args.image, "pull_policy": "never"},
                "lb": {"pull_policy": "never"},
                "upstream": upstream,
            },
            "configs": {"haproxy_config": {"file": str(config)}},
            "networks": {"default": {"ipam": {"config": [{"subnet": self.free_subnet()}]}}},
            "secrets": {name: {"file": str(secret_dir / name)} for name in
                        ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
        }
        path = self.temp / "override.json"
        path.write_text(json.dumps(overlay))
        return path

    def secrets_dir(self):
        directory = self.temp / "deploy"
        (directory / "scripts").mkdir(parents=True)
        shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", directory / "scripts/bootstrap-secrets.py")
        run(sys.executable, str(directory / "scripts/bootstrap-secrets.py"))
        return directory / "secrets"

    # -- management API --------------------------------------------------
    def mgmt(self, replica):
        return f"http://127.0.0.1:{self.ports[replica]}"

    def api(self, base, path, method="GET", body=None, expected=200):
        status, data = self.api_call(base, path, method, body, 30)
        assert status == expected, f"{path}: HTTP {status}, expected {expected}"
        return data

    def api_call(self, base, path, method="GET", body=None, seconds=30):
        """One session-authenticated management call; returns status and decoded body without asserting."""
        req = urllib.request.Request(f"{base}{path}",
                                     data=None if body is None else json.dumps(body).encode(), method=method,
                                     headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf",
                                              "X-CSRF-Token": self.csrf})
        try:
            response = self.client.open(req, timeout=seconds)
        except urllib.error.HTTPError as error:
            response = error
        except (OSError, urllib.error.URLError, http.client.HTTPException):
            return 0, None
        with response:
            payload = response.read()
            try:
                data = json.loads(payload or b"null")
            except ValueError:
                data = None
            return response.status, data

    def state(self, replica):
        return self.api(self.mgmt(replica), "/api/status")

    def versions(self):
        return {replica: self.state(replica)["configuration_version"] for replica in REPLICAS}

    def readyz(self, replica):
        return status_of(f"{self.mgmt(replica)}/readyz", seconds=4)

    def livez(self, replica):
        return status_of(f"{self.mgmt(replica)}/livez", seconds=4)

    # -- public traffic --------------------------------------------------
    def public(self, host=PLAIN_HOST, path="/", headers=None, timeout=6):
        """One HTTPS request through the load balancer; returns status, body and request id."""
        conn = http.client.HTTPSConnection(host, self.ports["https"], timeout=timeout,
                                           context=ssl._create_unverified_context())
        conn._create_connection = lambda *args, **kw: socket.create_connection(
            ("127.0.0.1", self.ports["https"]), timeout=timeout)
        with contextlib.closing(conn):
            conn.request("GET", path, headers=headers or {})
            response = conn.getresponse()
            body = response.read()
            return response.status, body, response.getheader("X-Request-ID") or ""

    def burst(self, host, count):
        rows = []
        for _ in range(count):
            status, failure = 0, ""
            try:
                status = self.public(host=host)[0]
            except (OSError, http.client.HTTPException) as error:
                failure = type(error).__name__
            rows.append({"at": 0.0, "status": status, "request_id": "", "error": failure})
        return rows

    def traffic(self, seconds, host=PLAIN_HOST, interval=TRAFFIC_INTERVAL, script=None):
        """Send requests through the LB for `seconds` while `script(start, timeline)` runs."""
        start = time.monotonic()
        timeline = {}
        worker = None
        if script:
            worker = threading.Thread(target=script, args=(start, timeline), daemon=True)
            worker.start()
        results = []
        while time.monotonic() - start < seconds:
            issued = time.monotonic()
            status, request_id, failure = 0, "", ""
            try:
                status, _, request_id = self.public(host=host)
            except (OSError, http.client.HTTPException) as error:
                failure = type(error).__name__
            results.append({"at": round(issued - start, 3), "status": status, "request_id": request_id,
                            "error": failure})
            time.sleep(max(0.0, interval - (time.monotonic() - issued)))
        if worker:
            worker.join(timeout=90)
        return results, timeline

    # -- measurement helpers ---------------------------------------------
    def await_version(self, replica, previous, seconds=30):
        start = time.monotonic()
        eventually(lambda: self.state(replica)["configuration_version"] != previous, seconds)
        return round(time.monotonic() - start, 2)

    def propagate(self, change):
        """Run a configuration change and time each replica's loaded version."""
        before = self.versions()
        change()
        return {replica: self.await_version(replica, before[replica]) for replica in REPLICAS}

    def wait_until(self, condition, seconds=90, interval=0.1):
        """Absolute monotonic time when `condition()` first holds, or None."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            settled = False
            try:
                settled = bool(condition())
            except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
                self.last_probe_error = type(error).__name__
            if settled:
                return time.monotonic()
            time.sleep(interval)
        return None

    def await_served_by(self, replica, seconds=60):
        """Wait until the LB routes a successful request to `replica` again.

        Returns the absolute monotonic time, or None. The replica's own access
        counter is the evidence: a request served by the other replica does
        not move it.
        """
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                last = self.state(replica)["access_events_generated"]
                break
            except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
                self.last_probe_error = type(error).__name__
                time.sleep(0.1)
        if last is None:
            return None
        while time.monotonic() < deadline:
            served = False
            try:
                status = self.public(host=PLAIN_HOST)[0]
                served = status == 200 and self.state(replica)["access_events_generated"] > last
            except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
                self.last_probe_error = type(error).__name__
            if served:
                return time.monotonic()
            time.sleep(0.1)
        return None

    def request_ids(self, results):
        return [row["request_id"] for row in results if REQUEST_ID.match(row["request_id"] or "")]

    def access_rows(self, ids):
        if not ids:
            return 0
        quoted = ",".join("'" + rid + "'" for rid in ids)
        return int(self.psql(f"SELECT count(*) FROM access_logs WHERE request_id IN ({quoted})"))

    def stdout_events(self, ids):
        if not ids:
            return 0
        text = "".join(self.docker("logs", self.container(replica)).stdout for replica in REPLICAS)
        return sum(1 for rid in ids if rid in text)

    def logging(self, results):
        ids = self.request_ids(results)
        time.sleep(2.0)
        stored = self.access_rows(ids)
        stdout = self.stdout_events(ids)
        return {"requests_with_response": len(ids), "stored_rows": stored, "stdout_events": stdout,
                "missing_from_database": len(ids) - stored, "missing_from_stdout": len(ids) - stdout}

    def dropped_counters(self):
        return {replica: {k: v for k, v in self.state(replica)["dropped_access_logs_by_cause"].items()}
                for replica in REPLICAS}

    # -- deployment ------------------------------------------------------
    def preflight(self):
        """Fail early, naming every image this host must already hold."""
        missing = {}
        for image, role in FIXTURE_IMAGES.items():
            if self.docker("image", "inspect", image, check=False).returncode:
                missing[image] = f"{role}; run: docker pull {image}"
        if self.docker("image", "inspect", self.args.image, check=False).returncode:
            missing[self.args.image] = f"build it with: docker build -t {self.args.image} ."
        if missing:
            raise RuntimeError("images missing on this host: "
                               + "; ".join(f"{image} ({hint})" for image, hint in missing.items()))

    def start(self):
        self.preflight()
        self.project_name = self.project("ref")
        secret_dir = self.secrets_dir()
        self.secret_dir = secret_dir
        self.override = self.override_for(secret_dir)
        # Port 0 lets Docker assign each host port at bind time, so no port is
        # reserved and released before Compose claims it; the real ports are
        # read back from the containers once they are up.
        self.ports = {}
        self.env = {**os.environ,
                    "HTTP_PUBLISH": "127.0.0.1:0",
                    "HTTPS_PUBLISH": "127.0.0.1:0",
                    "AEGIS_A_MANAGEMENT_PUBLISH": "127.0.0.1:0",
                    "AEGIS_B_MANAGEMENT_PUBLISH": "127.0.0.1:0"}
        self.compose("config", "--quiet")
        started = time.monotonic()
        self.compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "180",
                     "db", "redis", "upstream", "app_a", "app_b", "lb")
        self.ports = {"http": self.port("lb", 8080), "https": self.port("lb", 8443),
                      "app_a": self.port("app_a", 9090), "app_b": self.port("app_b", 9090)}
        for replica in REPLICAS:
            eventually(lambda replica=replica: self.readyz(replica) == 200, 120)
        self.record("startup", all_replicas_ready_seconds=round(time.monotonic() - started, 1),
                    ports=self.ports)
        network = self.docker("network", "ls", "-q", "--filter",
                              f"label=com.docker.compose.project={self.project_name}").stdout.split()[0]
        info = json.loads(self.docker("network", "inspect", network).stdout)[0]
        self.subnet = info["IPAM"]["Config"][0]["Subnet"]
        self.gateway = info["IPAM"]["Config"][0].get("Gateway", "")
        lb = json.loads(self.docker("inspect", self.container("lb")).stdout)[0]
        self.lb_ip = next(iter(lb["NetworkSettings"]["Networks"].values()))["IPAddress"]
        self.record("startup", lb_address=self.lb_ip, network=self.subnet, network_gateway=self.gateway)

    def configure(self):
        management = self.mgmt("app_a")
        self.api(management, "/api/setup", "POST", {
            "username": ADMIN_USER, "password": self.password,
            "secret": (self.secret_dir / "bootstrap_secret").read_text().strip()}, 201)
        self.csrf = self.api(management, "/api/login", "POST",
                             {"username": ADMIN_USER, "password": self.password})["csrf"]
        self.require("both replicas accept the shared administrator session",
                     all(self.api(self.mgmt(replica), "/api/me")["username"] == ADMIN_USER for replica in REPLICAS))
        cert = self.temp / "fixture-chain.pem"
        key = self.temp / "fixture-key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={HOST}",
            "-addext", f"subjectAltName=DNS:{HOST},DNS:{PLAIN_HOST}",
            "-addext", "basicConstraints=critical,CA:FALSE")
        certificate = self.api(management, "/api/certificates", "POST", {
            "name": "HA rehearsal certificate", "chain_pem": cert.read_text(),
            "private_key_pem": key.read_text()})["id"]
        sites = {}
        for name, host in (("protected", HOST), ("plain", PLAIN_HOST)):
            sites[name] = self.api(management, "/api/sites", "POST", {
                "name": f"HA rehearsal {name}", "hostnames": [host], "upstream": "http://upstream:8000",
                "certificate_id": certificate, "redirect_https": False, "preserve_host": True,
                "enabled": True})["id"]
        self.site = sites
        rows = {row["site_id"]: row["settings"] for row in self.api(management, "/api/protection-settings")}
        for site_id in sites.values():
            settings = dict(DEFAULT_PROTECTION)
            settings.update(rows.get(site_id, {}))
            settings["trusted_proxies"] = [f"{self.lb_ip}/32"]
            self.api(management, f"/api/protection-settings/{site_id}", "PUT", settings)
        self.require("fixture origin is proxied through the load balancer",
                     eventually(lambda: self.public(PLAIN_HOST)[:2] == (200, UPSTREAM_BODY.encode())) is True)
        self.enable_shared_counters()
        self.create_flood_policy()
        self.require("flood enforcement is visible before any failure",
                     eventually(lambda: any(row["status"] == 429 for row in self.burst(HOST, 8))) is True)
        self.baseline()

    def enable_shared_counters(self):
        management = self.mgmt("app_a")
        state = self.api(management, "/api/rate-state")
        self.api(management, "/api/rate-state", "PUT",
                 {"backend": "redis", "address": "redis:6379", "timeout_ms": 100, "revision": state["revision"]})
        started = time.monotonic()

        def loaded():
            for replica in REPLICAS:
                current = self.api(self.mgmt(replica), "/api/rate-state")
                assert current["settings"]["backend"] == "redis", current
                assert current["loaded_revision"] == current["revision"], current
            return True

        eventually(loaded, 30)
        self.record("baseline", shared_counters={"backend": "redis", "address": "redis:6379",
                                                 "loaded_on_both_replicas_seconds": round(time.monotonic() - started, 2)})

    def create_flood_policy(self):
        spec = {"name": POLICY_NAME, "description": "HA rehearsal shared per-client flood budget",
                "mode": "block", "flood_enabled": True, "requests_per_second": 2, "burst": 5,
                "site_requests_per_second": 1000, "site_burst": 2000, "bot_enabled": False,
                "block_empty_user_agent": False, "groups": []}
        self.policy = self.api(self.mgmt("app_a"), "/api/policies", "POST", {
            "spec": spec, "applications": [{"site_id": self.site["protected"], "source_cidrs": [], "priority": 10000}],
            "revision": 0})["id"]

    def baseline(self):
        before = self.versions()
        marker = self.propagate(lambda: self.api(self.mgmt("app_a"), "/api/address-objects", "POST", {
            "name": "ha-baseline-marker", "value": "198.51.100.0/24"}))

        def trusted_row():
            self.public(host=PLAIN_HOST)
            rows = self.api(self.mgmt("app_a"),
                            f"/api/access-logs?limit=5&site_id={self.site['plain']}").get("rows", [])
            assert rows, "no access row for the fixture application yet"
            source = rows[0].get("client_ip") or rows[0].get("peer") or ""
            assert source == self.gateway, f"client_ip={source}, expected trusted claim {self.gateway}"
            return rows[0]

        proxied = eventually(trusted_row, 30)
        client_ip = proxied.get("client_ip") or proxied.get("peer") or ""
        served = {}
        for replica in REPLICAS:
            served[replica] = self.state(replica)["access_events_generated"]
        results, _ = self.traffic(2.0, PLAIN_HOST)
        after = {replica: self.state(replica)["access_events_generated"] for replica in REPLICAS}
        self.record("baseline",
                    configuration_propagation_seconds=marker,
                    configuration_version=before["app_a"],
                    client_ip_through_balancer=client_ip,
                    balancer_address=self.lb_ip,
                    network_gateway=self.gateway,
                    distribution={replica: after[replica] - served[replica] for replica in REPLICAS},
                    traffic=summarize(results),
                    enforcement_burst=self._status_counts(self.burst(HOST, 8)))
        self.require("client identity resolves through the trusted balancer",
                     client_ip == self.gateway and self.gateway != self.lb_ip,
                     f"client_ip={client_ip} gateway={self.gateway} balancer={self.lb_ip}")
        self.require("both replicas serve traffic through the balancer",
                     all(after[replica] - served[replica] > 0 for replica in REPLICAS),
                     json.dumps({replica: after[replica] - served[replica] for replica in REPLICAS}))
        self.require("configuration change reaches both replicas",
                     all(value < 10 for value in marker.values()), json.dumps(marker))

    @staticmethod
    def _status_counts(results):
        counts = {}
        for row in results:
            key = str(row["status"]) if row["status"] else "error"
            counts[key] = counts.get(key, 0) + 1
        return counts

    # -- scenario 1: kill one replica ------------------------------------
    def replica_loss(self):
        victim = self.container("app_a")

        def script(start, timeline):
            time.sleep(1.5)
            timeline["kill_at"] = round(time.monotonic() - start, 3)
            self.docker("kill", victim)
            time.sleep(0.5)
            timeline["readyz_after_kill"] = {"app_a": self.readyz("app_a"), "app_b": self.readyz("app_b")}

        results, timeline = self.traffic(7.0, PLAIN_HOST, script=script)
        summary = summarize(results)
        self.record("replica_loss", traffic=summary, kill_at_seconds=timeline.get("kill_at"),
                    readiness_after_kill=timeline.get("readyz_after_kill"))
        self.require("killing one replica leaves the surviving replica ready",
                     timeline.get("readyz_after_kill") == {"app_a": 0, "app_b": 200},
                     json.dumps(timeline.get("readyz_after_kill")))
        self.require("allowed traffic keeps flowing through the surviving replica",
                     summary["statuses"].get("200", 0) >= len(results) - 4, json.dumps(summary))
        before = self.state("app_b")["configuration_version"]
        self.api(self.mgmt("app_b"), "/api/address-objects", "POST",
                 {"name": "ha-replica-loss-marker", "value": "198.51.100.0/24"})
        surviving = self.await_version("app_b", before)
        current = self.state("app_b")["configuration_version"]
        self.record("replica_loss", surviving_replica_propagation_seconds=surviving,
                    configuration_version_while_one_replica_down=current)
        self.require("configuration still propagates on the surviving replica",
                     surviving < 10, f"{surviving}s")
        restart_abs = time.monotonic()
        self.docker("start", victim)
        self.refresh_ports("app_a")
        ready_abs = self.wait_until(lambda: self.readyz("app_a") == 200, 90)
        ready = None if ready_abs is None else round(ready_abs - restart_abs, 2)
        self.record("replica_loss", restart_to_ready_seconds=ready)
        if ready is None:
            info = json.loads(self.docker("inspect", victim).stdout)[0]["State"]
            logs = self.docker("logs", "--tail", "12", victim, check=False).stdout + self.docker("logs", "--tail", "12", victim, check=False).stderr
            self.require("restarted replica becomes ready", False,
                         f"readyz={self.readyz('app_a')} state={info.get('Status')} logs={logs[-700:]}")
        self.require("restarted replica becomes ready", ready is not None, f"{ready}s")
        catch_up_abs = self.wait_until(lambda: self.state("app_a")["configuration_version"] == current, 60)
        catch_up = None if catch_up_abs is None else round(catch_up_abs - restart_abs, 2)
        self.record("replica_loss", restart_to_configuration_current_seconds=catch_up)
        served_abs = self.await_served_by("app_a", seconds=60)
        served = None if served_abs is None else round(served_abs - restart_abs, 2)
        self.record("replica_loss", restart_to_serving_traffic_seconds=served)
        self.require("restarted replica rejoins the load balancer", served is not None, f"{served}s")
        self.record("replica_loss", logging=self.logging(results))

    # -- scenario 2: interrupt PostgreSQL ---------------------------------
    def postgres_loss(self):
        def script(start, timeline):
            time.sleep(1.2)
            timeline["stop_at"] = round(time.monotonic() - start, 3)
            self.docker("stop", self.container("db"))
            time.sleep(2.5)
            timeline["readyz_during_outage"] = {"app_a": self.readyz("app_a"), "app_b": self.readyz("app_b")}
            timeline["livez_during_outage"] = {"app_a": self.livez("app_a"), "app_b": self.livez("app_b")}
            probe = time.monotonic()
            timeline["sites_status_during_outage"] = self.api_call(self.mgmt("app_a"), "/api/sites", seconds=40)[0]
            timeline["sites_probe_seconds"] = round(time.monotonic() - probe, 2)
            timeline["login_status_during_outage"] = status_of(
                f"{self.mgmt('app_a')}/api/login", "POST",
                {"username": ADMIN_USER, "password": self.password}, seconds=40)
            timeline["configuration_write_during_outage"] = self.api_call(
                self.mgmt("app_a"), "/api/address-objects", "POST",
                {"name": "ha-outage-write", "value": "198.51.100.0/24"}, seconds=40)[0]
            timeline["enforcement_during_outage"] = self._status_counts(self.burst(HOST, 8))

        results, timeline = self.traffic(12.0, PLAIN_HOST, script=script)
        summary = summarize(results)
        self.record("postgres_loss", traffic=summary, stopped_at_seconds=timeline.get("stop_at"),
                    readiness_during_outage={"readyz": timeline.get("readyz_during_outage"),
                                             "livez": timeline.get("livez_during_outage")},
                    administration_during_outage={"sites": timeline.get("sites_status_during_outage"),
                                                  "sites_probe_seconds": timeline.get("sites_probe_seconds"),
                                                  "login": timeline.get("login_status_during_outage"),
                                                  "configuration_write": timeline.get("configuration_write_during_outage")},
                    enforcement_during_outage=timeline.get("enforcement_during_outage"))
        self.require("allowed traffic keeps flowing while PostgreSQL is down",
                     summary["statuses"].get("200", 0) >= len(results) - 2, json.dumps(summary))
        self.require("both replicas stay ready during the database outage",
                     timeline.get("readyz_during_outage") == {"app_a": 200, "app_b": 200},
                     json.dumps(timeline.get("readyz_during_outage")))
        self.require("administration and sign-in do not serve while PostgreSQL is down",
                     timeline.get("sites_status_during_outage") != 200
                     and timeline.get("login_status_during_outage") != 200
                     and timeline.get("configuration_write_during_outage") != 200,
                     f"sites={timeline.get('sites_status_during_outage')} login={timeline.get('login_status_during_outage')} "
                     f"write={timeline.get('configuration_write_during_outage')}")
        self.require("cached flood enforcement still decides during the database outage",
                     "429" in (timeline.get("enforcement_during_outage") or {}),
                     json.dumps(timeline.get("enforcement_during_outage")))
        self._outage_results = results

    def container_ip(self, service):
        info = json.loads(self.docker("inspect", self.container(service)).stdout)[0]
        return next(iter(info["NetworkSettings"]["Networks"].values()))["IPAddress"]

    # -- scenario 3: restart a replica during the outage -----------------
    def cold_start(self):
        victim = self.container("app_b")
        address_before = self.container_ip("app_b")

        def script(start, timeline):
            time.sleep(0.8)
            restart_abs = time.monotonic()
            timeline["restart_at"] = round(restart_abs - start, 3)
            self.docker("restart", victim)
            self.refresh_ports("app_b")
            live_abs = self.wait_until(lambda: self.livez("app_b") == 200, 30)
            timeline["process_livez_seconds"] = None if live_abs is None else round(live_abs - restart_abs, 2)
            time.sleep(0.5)
            timeline["readyz_after_restart"] = self.readyz("app_b")
            timeline["public_listener_probe"] = {
                "unready": self.probe_public_listener("app_b"),
                "ready_survivor": self.probe_public_listener("app_a")}

        results, timeline = self.traffic(9.0, PLAIN_HOST, script=script)
        summary = summarize(results)
        readyz_after = self.readyz("app_b")
        address_after = self.container_ip("app_b")
        self.record("cold_start", traffic=summary, restart_at_seconds=timeline.get("restart_at"),
                    process_livez_seconds=timeline.get("process_livez_seconds"),
                    readyz_while_database_down=timeline.get("readyz_after_restart"),
                    readyz_after_window=readyz_after,
                    public_listener_while_unready=timeline.get("public_listener_probe"),
                    survivor_address=self.container_ip("app_a"),
                    restarted_replica_address={"before": address_before, "after": address_after},
                    surviving_replica_readyz=self.readyz("app_a"))
        self.require("restarting one replica during the database outage leaves traffic on the survivor",
                     summary["statuses"].get("200", 0) >= len(results) - 2,
                     json.dumps(summary))
        self.require("the restarted replica is alive but not ready without the database",
                     timeline.get("process_livez_seconds") is not None
                     and timeline.get("readyz_after_restart") == 503 and readyz_after == 503,
                     f"livez={timeline.get('process_livez_seconds')}s readyz={timeline.get('readyz_after_restart')}/{readyz_after}")
        probe = timeline.get("public_listener_probe") or {}
        self.require("the public-listener probe completes a TLS handshake against the ready survivor",
                     (probe.get("ready_survivor") or {}).get("tcp") == "connected"
                     and (probe.get("ready_survivor") or {}).get("tls") == "ok",
                     json.dumps(probe))
        self.require("an unready replica still accepts TCP connections on its public listener",
                     (probe.get("unready") or {}).get("tcp") == "connected",
                     json.dumps(probe))
        self.require("an unready replica cannot complete a TLS handshake on its public listener",
                     (probe.get("unready") or {}).get("tls") != "ok",
                     json.dumps(probe))
        self._cold_start_results = results

    @staticmethod
    def proxy_protocol_v2_header():
        """A minimal valid PROXY protocol v2 header (IPv4, STREAM) with documentation-range addresses."""
        return (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack("!H", 12)
                + socket.inet_aton("192.0.2.10") + socket.inet_aton("192.0.2.20")
                + struct.pack("!HH", 40000, 8443))

    def probe_public_listener(self, replica, host=HOST):
        """PROXY v2 header, TCP connect and TLS handshake to a replica's public listener.

        Runs inside the fixture origin container. The replicas require a PROXY
        protocol header before any TLS byte, so a headerless probe fails against
        every replica; sending the header makes a failure against an unready
        replica meaningful, and the same probe against a ready replica must
        report tls=ok.
        """
        script = (
            "import socket, ssl\n"
            f"HEADER = {self.proxy_protocol_v2_header()!r}\n"
            "try:\n"
            f"    raw = socket.create_connection(('{replica}', 8443), 3)\n"
            "    print('tcp=connected')\n"
            "except OSError:\n"
            "    print('tcp=refused')\n"
            "    raise SystemExit(0)\n"
            "try:\n"
            "    raw.sendall(HEADER)\n"
            "    ctx = ssl._create_unverified_context()\n"
            f"    wrapped = ctx.wrap_socket(raw, server_hostname='{host}')\n"
            "    wrapped.close()\n"
            "    print('tls=ok')\n"
            "except (OSError, ValueError):\n"
            "    print('tls=failed')\n"
            "finally:\n"
            "    raw.close()\n")
        output = self.docker("exec", self.container("upstream"), "python3", "-c", script, check=False).stdout
        return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)

    # -- scenario 4: restore PostgreSQL -----------------------------------
    def restore(self):
        def script(start, timeline):
            time.sleep(1.0)
            timeline["start_db_at"] = round(time.monotonic() - start, 3)
            timeline["start_db_abs"] = time.monotonic()
            self.docker("start", self.container("db"))

        results, timeline = self.traffic(10.0, PLAIN_HOST, script=script)
        summary = summarize(results)
        started_abs = timeline.get("start_db_abs") or time.monotonic()

        administration_abs = self.wait_until(lambda: self.state("app_a") is not None, 90)
        cold_ready_abs = self.wait_until(lambda: self.readyz("app_b") == 200, 90)

        def same_version():
            versions = self.versions()
            assert versions["app_a"] == versions["app_b"], json.dumps(versions)
            return versions

        versions = eventually(same_version, 60, 0.2)
        versions_abs = time.monotonic()
        cold_serving_abs = self.await_served_by("app_b", seconds=60)
        administration = None if administration_abs is None else round(administration_abs - started_abs, 2)
        cold_ready = None if cold_ready_abs is None else round(cold_ready_abs - started_abs, 2)
        cold_serving = None if cold_serving_abs is None else round(cold_serving_abs - started_abs, 2)
        self.record("restore", traffic=summary, started_at_seconds=timeline.get("start_db_at"),
                    administration_available_seconds=administration,
                    cold_replica_ready_seconds=cold_ready,
                    cold_replica_serving_seconds=cold_serving,
                    both_replicas_configuration_current_seconds=round(versions_abs - started_abs, 2),
                    configuration_versions=versions)
        self.require("traffic never failed while PostgreSQL restarted",
                     summary["statuses"].get("200", 0) >= len(results) - 2, json.dumps(summary))
        self.require("administration returns after PostgreSQL restarts",
                     administration is not None, f"{administration}s")
        if cold_ready is None or cold_serving is None:
            lb_logs = [line for line in self.docker("logs", self.container("lb"), check=False).stdout.splitlines()
                       if "app_b" in line][-6:]
            probe = self.docker("exec", self.container("lb"), "wget", "-qS", "-O-",
                                "http://app_b:9090/readyz", check=False)
            stats = self.docker("exec", self.container("lb"), "wget", "-qO-",
                                "http://127.0.0.1:8404/;csv", check=False).stdout.splitlines()
            checks = []
            if stats:
                header = stats[0].lstrip("# ").split(",")
                index = {name: position for position, name in enumerate(header)}
                for line in stats[1:]:
                    fields = line.split(",")
                    if len(fields) > len(header) - 1 and fields[index.get("svname", 1)] == "app_b":
                        checks.append({key: fields[index[key]] for key in
                                       ("pxname", "status", "check_status", "check_code", "check_desc", "lastchg")
                                       if key in index})
            counters = {replica: self.state(replica)["access_events_generated"] for replica in REPLICAS}
            self.require("the cold-started replica becomes ready and rejoins the balancer", False,
                         f"ready={cold_ready}s serving={cold_serving}s counters={counters} "
                         f"lb_app_b={lb_logs} stats={checks} from_lb={probe.stderr[-200:]} {probe.stdout[-100:]}")
        self.require("the cold-started replica becomes ready and rejoins the balancer",
                     cold_ready is not None and cold_serving is not None,
                     f"ready={cold_ready}s serving={cold_serving}s")
        # Logging loss for the outage window is only observable once PostgreSQL is back.
        outage_logging = self.logging(self._outage_results)
        self.record("postgres_loss", logging=outage_logging,
                    dropped_access_logs_by_cause=self.dropped_counters())
        self.record("cold_start", logging=self.logging(self._cold_start_results))
        self.require("events served during the database outage were lost from the database, not stdout",
                     outage_logging["stdout_events"] == outage_logging["requests_with_response"]
                     and outage_logging["missing_from_database"] > 0,
                     json.dumps(outage_logging))
        propagation = self.propagate(lambda: self.api(self.mgmt("app_a"), "/api/address-objects", "POST", {
            "name": "ha-restore-marker", "value": "198.51.100.0/24"}))
        self.record("restore", configuration_propagation_after_restore_seconds=propagation)

    # -- scenario 5: Redis unavailable while shared enforcement is on -----
    def set_flood_budget(self, rate, burst):
        policy = next(p for p in self.api(self.mgmt("app_a"), "/api/policies") if p["id"] == self.policy)
        spec = dict(policy["spec"])
        spec["requests_per_second"], spec["burst"] = rate, burst
        return self.propagate(lambda: self.api(self.mgmt("app_a"), f"/api/policies/{self.policy}", "PUT", {
            "spec": spec, "applications": policy["applications"], "revision": policy["revision"]}))

    def counter_loss(self):
        state = self.api(self.mgmt("app_a"), "/api/rate-state")
        self.require("shared counters are loaded on both replicas before the Redis scenario",
                     all(self.api(self.mgmt(replica), "/api/rate-state")["loaded_revision"] == state["revision"]
                         for replica in REPLICAS), json.dumps(state))
        raised = self.set_flood_budget(1000, 2000)
        allowed = self.burst(HOST, 8)
        self.require("a raised shared budget allows the burst",
                     all(row["status"] == 200 for row in allowed), json.dumps(self._status_counts(allowed)))
        self.record("counter_loss", budget_raise_propagation_seconds=raised)

        def script(start, timeline):
            time.sleep(1.2)
            timeline["stop_at"] = round(time.monotonic() - start, 3)
            self.docker("stop", self.container("redis"))
            time.sleep(2.0)
            timeline["readyz_during_outage"] = {"app_a": self.readyz("app_a"), "app_b": self.readyz("app_b")}
            timeline["administration_during_outage"] = self.api_call(self.mgmt("app_a"), "/api/sites", seconds=20)[0]

        results, timeline = self.traffic(8.0, HOST, script=script)
        summary = summarize(results)
        after_stop = statuses_since(results, (timeline.get("stop_at") or 0.0) + 0.8)
        self.record("counter_loss", traffic=summary, stopped_at_seconds=timeline.get("stop_at"),
                    statuses_after_redis_stopped=after_stop,
                    readiness_during_outage=timeline.get("readyz_during_outage"),
                    administration_during_outage=timeline.get("administration_during_outage"))
        self.require("an enforcing shared counter answers 503 while Redis is unavailable",
                     bool(after_stop) and set(after_stop) == {"503"}, json.dumps(after_stop))
        self.require("readiness and administration stay healthy while Redis is unavailable",
                     timeline.get("readyz_during_outage") == {"app_a": 200, "app_b": 200}
                     and timeline.get("administration_during_outage") == 200,
                     f"readyz={timeline.get('readyz_during_outage')} sites={timeline.get('administration_during_outage')}")
        unaffected, _ = self.traffic(2.5, PLAIN_HOST)
        self.record("counter_loss", unaffected_application=summarize(unaffected))
        self.require("an application without an enforcing shared budget keeps serving",
                     summarize(unaffected)["statuses"].get("200", 0) == len(unaffected),
                     json.dumps(summarize(unaffected)))
        failures = {replica: self.api(self.mgmt(replica), "/api/rate-state")["backend_failures"]
                    for replica in REPLICAS}
        self.record("counter_loss", backend_failures=failures)
        logging = self.logging(results)
        self.record("counter_loss", logging=logging)
        self.require("logging is unaffected while PostgreSQL is up",
                     logging["missing_from_database"] == 0, json.dumps(logging))

        def restore_redis(start, timeline):
            time.sleep(1.0)
            timeline["start_redis_at"] = round(time.monotonic() - start, 3)
            self.docker("start", self.container("redis"))

        restored, recovery = self.traffic(8.0, HOST, script=restore_redis)
        started_at = recovery.get("start_redis_at", 0.0)
        first_allowed = next((row for row in restored
                              if row["at"] >= started_at and row["status"] == 200), None)
        recovered = None if first_allowed is None else round(first_allowed["at"] - started_at, 2)
        self.record("counter_loss", traffic_after_restart=summarize(restored),
                    enforcement_restored_seconds=recovered)
        self.require("shared enforcement resumes after Redis restarts",
                     recovered is not None, f"{recovered}s")
        self.require("requests served after the restart are allowed again",
                     summarize(restored)["statuses"].get("200", 0) > 0,
                     json.dumps(summarize(restored)))

    # -- finish ------------------------------------------------------------
    def cleanup(self):
        """Remove only this run's containers, networks and volumes, by project label."""
        for project in self.projects:
            label = f"label=com.docker.compose.project={project}"
            containers = self.docker("ps", "-aq", "--filter", label, check=False).stdout.split()
            if containers:
                self.docker("rm", "-f", *containers, check=False)
            for kind in ("network", "volume"):
                items = self.docker(kind, "ls", "-q", "--filter", label, check=False).stdout.split()
                if items:
                    self.docker(kind, "rm", *items, check=False)
        shutil.rmtree(self.temp, ignore_errors=True)

    def finish(self):
        report = {"rehearsal": "aegis-waf high-availability reference",
                  "image": self.args.image, "started_at": self.started, "finished_at": utcnow(),
                  "checks": self.checks, "failed": sum(1 for check in self.checks if not check["ok"]),
                  **self.records}
        if self.args.report:
            Path(self.args.report).write_text(json.dumps(report, indent=2) + "\n")
            print(f"report: {self.args.report}", flush=True)
        return report


def main():
    parser = argparse.ArgumentParser(description="Rehearse the high-availability reference topology.")
    parser.add_argument("--image", default="aegis-waf:ha-rehearsal",
                        help="Aegis image already present on this Docker host")
    parser.add_argument("--report", default="", help="write the JSON report to this path")
    args = parser.parse_args()
    rehearsal = HaRehearsal(args)
    try:
        rehearsal.start()
        rehearsal.configure()
        rehearsal.replica_loss()
        rehearsal.postgres_loss()
        rehearsal.cold_start()
        rehearsal.restore()
        rehearsal.counter_loss()
    except (AssertionError, RuntimeError, OSError) as error:
        rehearsal.check("rehearsal completed", False, first_line(str(error)))
        report = rehearsal.finish()
        print(f"FAILED after {len(rehearsal.checks)} checks", flush=True)
        return 1
    finally:
        rehearsal.cleanup()
    report = rehearsal.finish()
    print(f"{len(report['checks']) - report['failed']}/{len(report['checks'])} checks passed", flush=True)
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
