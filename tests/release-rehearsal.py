#!/usr/bin/env python3
"""Rehearse the published release gate against a disposable deployment.

This is the executable half of docs/operator-verification.md. It starts the
candidate image **by digest** in throwaway Compose projects with fresh volumes
and fresh secrets, and records what it observed:

  provenance      digest, revision label, build time, expected workflow run
  clean install   healthcheck, one-time setup, authenticated management
  protection      a harmless synthetic header rule blocks and allows
  backup/restore  database dump + configuration bundle restored into fresh
                  volumes with the original deployment key, and refused with a
                  different one
  upgrade         previous published digest upgraded in place, then rolled
                  back, with the serving container's image asserted after every
                  swap
  agent boundary  read-only key, scoped key denied outside its grant, and the
                  single-use simulation receipt before a live policy change
  metrics         management metrics require the key; the public listener never
                  exposes gateway metrics

Nothing here is a live target: the only origin is a fixture container on the
project network, all ports bind to 127.0.0.1, and every project is removed on
exit. No tag, registry push or release publication is involved.

Usage:
  python3 tests/release-rehearsal.py [--image DIGEST_REF] [--previous DIGEST_REF]
      [--workflow-url URL] [--report PATH] [--skip-upgrade] [--skip-mcp]
"""
import argparse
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

import test_networks
from upgrade_rehearsal import UpgradeDataStep, UpgradeOptions

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = "ghcr.io/nextgridit-team/aegis-waf@sha256:1c575c8b4025d5dae489daa06f6912abd521b80750da824badfdc783ae3b2f31"
PREVIOUS = "ghcr.io/nextgridit-team/aegis-waf@sha256:0d8100e73fb8a483e213b19f085d8d245cee7c245b3924120f7041dbd5092e9c"
UPSTREAM_BODY = "rehearsal upstream"


def run(*args, check=True, stdin=None, env=None):
    result = subprocess.run(args, text=True, capture_output=True, input=stdin, env=env)
    if check and result.returncode:
        output = "\n".join(part.strip() for part in (result.stderr, result.stdout) if part and part.strip())
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(args)}\n{output}".rstrip())
    return result


def eventually(fn, seconds=120):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError, http.client.HTTPException) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError(f"timed out waiting for readiness: {last}") from last


class Rehearsal:
    def __init__(self, args):
        self.args = args
        self.checks = []
        self.records = {}
        self.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.temp = Path(tempfile.mkdtemp(prefix="aegis-rehearsal-"))
        self.projects = []
        self.networks = {}
        self.active = ""
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    # -- bookkeeping -----------------------------------------------------
    def check(self, name, ok, detail=""):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail else ""), flush=True)

    def require(self, name, condition, detail=""):
        self.check(name, condition, detail)
        if not condition:
            raise AssertionError(f"{name}: {detail}")

    # -- compose ---------------------------------------------------------
    def project(self, name):
        project = f"aegis-rehearsal-{name}-{secrets.token_hex(3)}"
        self.projects.append(project)
        return project

    def compose(self, project, overlay, *args, check=True):
        self.active = project
        network = self.networks.get(project)
        command = ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay)]
        if network is not None:
            command += ["-f", str(network.path)]
        if args and args[0] == "up" and network is not None:
            return network.retry(lambda: run(*command, *args, check=check))
        return run(*command, *args, check=check)

    def ensure_image(self, reference):
        """Fetch a missing image by its pinned reference before a step needs it."""
        if run("docker", "image", "inspect", reference, check=False).returncode == 0:
            return
        print(f"pulling {reference}", flush=True)
        run("docker", "pull", reference)

    def container_logs(self, tail=30):
        """Last log lines of every container in the step's Compose project."""
        if not self.active:
            return []
        try:
            names = run("docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={self.active}",
                        "--format", "{{.Names}}", check=False).stdout.split()
        except (OSError, RuntimeError):
            return []
        lines = []
        for name in names:
            try:
                result = run("docker", "logs", "--tail", str(tail), name, check=False)
            except (OSError, RuntimeError):
                continue
            body = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part and part.strip())
            if body:
                lines.append(f"--- {name}: last {tail} log lines ---")
                lines.extend(body.splitlines()[-tail:])
        return lines

    def report_failure(self, error):
        """Print the failing step's cause and the container log tails."""
        cause = str(error).strip() or type(error).__name__
        print(f"FAILED: {cause}", file=sys.stderr, flush=True)
        for line in self.container_logs():
            print(line, file=sys.stderr, flush=True)

    def container(self, project, overlay, service):
        return self.compose(project, overlay, "ps", "-a", "-q", service).stdout.strip()

    def serving_image(self, project, overlay):
        """Image ID and revision label of the container actually serving."""
        info = json.loads(run("docker", "inspect", self.container(project, overlay, "app")).stdout)[0]
        labels = json.loads(run("docker", "image", "inspect", info["Image"]).stdout)[0]["Config"].get("Labels") or {}
        return info["Image"], labels.get("org.opencontainers.image.revision", "")

    def port(self, project, overlay, service, internal):
        value = self.compose(project, overlay, "port", service, str(internal)).stdout.strip()
        assert value.startswith("127.0.0.1:"), f"port not host-local: {value}"
        return int(value.rsplit(":", 1)[1])

    def overlay_for(self, image, secret_dir, extra=None, project=""):
        overlay = {
            "services": {
                "app": {"image": image, "pull_policy": "never"},
                "upstream": {
                    "image": "python:3.13-alpine",
                    "pull_policy": "never",
                    "user": "10001:10001",
                    "entrypoint": ["python3"],
                    "command": ["-c", "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n"
                                "    def do_GET(self):\n        body=b'" + UPSTREAM_BODY + "'\n"
                                "        self.send_response(200)\n        self.send_header('Content-Length',str(len(body)))\n"
                                "        self.end_headers()\n        self.wfile.write(body)\n"
                                "    def log_message(self,*a):\n        pass\n"
                                "http.server.HTTPServer(('0.0.0.0',8000),H).serve_forever()"],
                    "ports": ["127.0.0.1:0:8000"],
                    "read_only": True,
                    "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                    "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                },
            },
            "secrets": {name: {"file": str(secret_dir / name)} for name in
                        ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
        }
        if extra:
            for service, values in extra.items():
                overlay["services"].setdefault(service, {}).update(values)
        if project and project not in self.networks:
            self.networks[project] = test_networks.ComposeNetwork(project, self.temp)
        path = self.temp / f"override-{secrets.token_hex(3)}.json"
        path.write_text(json.dumps(overlay))
        return path

    def secrets_dir(self, name):
        directory = self.temp / name
        if not directory.exists():
            (directory / "scripts").mkdir(parents=True)
            shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", directory / "scripts/bootstrap-secrets.py")
            run(sys.executable, str(directory / "scripts/bootstrap-secrets.py"), check=True)
        return directory / "secrets"

    # -- management API --------------------------------------------------
    def api(self, base, path, method="GET", body=None, expected=200, token=None, raw=False):
        req = urllib.request.Request(f"{base}{path}",
            data=None if body is None else json.dumps(body).encode(), method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            response = self.client.open(req, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read()
            if raw:
                assert response.status == expected, f"{path}: HTTP {response.status}, expected {expected}"
                return payload, dict(response.getheaders())
            data = json.loads(payload or b"null")
            shown = "<one-time credential redacted>" if path.startswith("/api/agent-keys") else data
            assert response.status == expected, f"{path}: HTTP {response.status} {shown}, expected {expected}"
            return data

    def public(self, port, host, headers=None, path="/"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        with contextlib.closing(conn):
            request_headers = {"Host": host}
            request_headers.update(headers or {})
            conn.request("GET", path, headers=request_headers)
            response = conn.getresponse()
            body = response.read()
            return response.status, body

    # -- checks ----------------------------------------------------------
    def provenance(self):
        # A tag is a moving pointer, so the gate refuses anything that is not
        # pinned by digest before it inspects the image at all.
        if "@sha256:" not in self.args.image:
            raise AssertionError(f"--image is not pinned by digest: {self.args.image}")
        self.ensure_image(self.args.image)
        info = json.loads(run("docker", "image", "inspect", self.args.image).stdout)[0]
        digest = self.args.image.rsplit("@", 1)[1]
        labels = info["Config"].get("Labels") or {}
        self.records["image"] = {
            "reference": self.args.image,
            "digest": digest,
            "image_id": info["Id"],
            "revision": labels.get("org.opencontainers.image.revision", ""),
            "source": labels.get("org.opencontainers.image.source", ""),
            "created": info["Created"],
            "workflow_url": self.args.workflow_url,
        }
        self.require("image is the pinned digest", any(digest in ref for ref in info.get("RepoDigests") or []),
                     f"{len(info.get('RepoDigests') or [])} repo digests")
        self.require("image records a source revision", len(labels.get("org.opencontainers.image.revision", "")) == 40,
                     labels.get("org.opencontainers.image.revision", "missing"))
        self.require("image records the project source", labels.get("org.opencontainers.image.source", "").endswith("Aegis-WAF"),
                     labels.get("org.opencontainers.image.source", "missing"))
        if self.args.workflow_url:
            self.require("workflow run URL is on the project", self.args.workflow_url.startswith("https://github.com/nextgridit-team/Aegis-WAF/"),
                         self.args.workflow_url)
        self.require("no local build shortcuts", "local" not in labels.get("org.opencontainers.image.revision", "local").lower(),
                     "revision label is a commit, not a working tree")

    def clean_install(self):
        project = self.project("install")
        secrets_dir = self.secrets_dir("install")
        overlay = self.overlay_for(self.args.image, secrets_dir, project=project)
        env_patch = {"HTTP_PUBLISH": "127.0.0.1:0", "HTTPS_PUBLISH": "127.0.0.1:0", "MANAGEMENT_PUBLISH": "127.0.0.1:0"}
        os.environ.update(env_patch)
        self.compose(project, overlay, "config", "--quiet")
        self.compose(project, overlay, "up", "--no-build", "--wait", "--wait-timeout", "180", "db", "upstream", "app")
        mgmt = f"http://127.0.0.1:{self.port(project, overlay, 'app', 9090)}"
        web = self.port(project, overlay, "app", 8080)
        cid = self.container(project, overlay, "app")
        run("docker", "exec", cid, "aegis-waf", "healthcheck")
        self.require("unauthenticated management is refused", True if self._status(f"{mgmt}/api/policies") == 401 else False,
                     f"HTTP {self._status(f'{mgmt}/api/policies')}")
        password = secrets.token_urlsafe(32)
        self.api(mgmt, "/api/setup", "POST", {"username": "rehearsal-admin", "password": password,
                 "secret": (secrets_dir / "bootstrap_secret").read_text().strip()}, 201)
        self.csrf = self.api(mgmt, "/api/login", "POST", {"username": "rehearsal-admin", "password": password})["csrf"]
        self.require("authenticated management session", self.api(mgmt, "/api/me")["username"] == "rehearsal-admin")
        self.records["install"] = {"ports": {"management": 9090, "http": 8080}, "image": self.args.image}
        self.install = (project, overlay, mgmt, web, password, secrets_dir)
        status, body = self.public(web, "rehearsal.example.com")
        self.require("unnamed host is not served", status == 421, f"HTTP {status}")
        return project, overlay, mgmt, web, password, secrets_dir

    def _status(self, url):
        """Status from an anonymous client: no session cookie, no bearer token."""
        req = urllib.request.Request(url)
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            return 0

    def protection(self):
        project, overlay, mgmt, web, _, _ = self.install
        cert = self.temp / "fixture-chain.pem"
        key = self.temp / "fixture-key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=rehearsal.example.com",
            "-addext", "subjectAltName=DNS:rehearsal.example.com", "-addext", "basicConstraints=critical,CA:FALSE")
        cert_id = self.api(mgmt, "/api/certificates", "POST", {"name": "Rehearsal fixture",
            "chain_pem": cert.read_text(), "private_key_pem": key.read_text()})["id"]
        # Create the fixture application without an assigned policy (0). A new
        # application otherwise gets the built-in Observe baseline, and an
        # assigned policy replaces standalone rule activation.
        site_id = self.api(mgmt, "/api/sites", "POST", {"name": "Rehearsal fixture",
            "hostnames": ["rehearsal.example.com"], "upstream": "http://upstream:8000",
            "certificate_id": cert_id, "redirect_https": False, "preserve_host": True, "enabled": True,
            "initial_policy_id": 0})["id"]
        def proxied():
            response = self.public(web, "rehearsal.example.com")
            assert response == (200, UPSTREAM_BODY.encode()), f"HTTP {response[0]}"
            return True

        self.require("fixture origin is proxied", eventually(proxied))
        rule = self.api(mgmt, "/api/rules", "POST", {"schema_version": 1, "name": "Rehearsal synthetic header",
            "scope": {"site_id": site_id}, "all": [{"field": "header", "key": "X-Rehearsal", "op": "equals", "value": "block"}],
            "action": "observe", "ttl_seconds": 3600, "evidence_ids": []})["id"]
        self.api(mgmt, f"/api/rules/{rule}/activate", "POST", {"action": "block", "ttl_seconds": 3600}, 200)
        blocked = eventually(lambda: self.blocked(web))  # activation reloads asynchronously
        allowed = self.public(web, "rehearsal.example.com", {"X-Aegis-Rehearsal": "no"})
        self.require("synthetic header rule blocks a matching request", blocked, "HTTP 403")
        self.require("the same request without the header is allowed", allowed == (200, UPSTREAM_BODY.encode()), f"HTTP {allowed[0]}")
        def recorded():
            rows = self.api(mgmt, "/api/access-logs?limit=50").get("rows", [])
            matching = [row for row in rows if row.get("status") == 403 and row.get("blocked")
                        and str(rule) in json.dumps(row.get("rule_results") or [])]
            assert matching, f"{len(rows)} rows, none blocked by rule {rule}: " + json.dumps(rows[:1])[:300]
            return matching

        matching = eventually(recorded)
        self.require("the block is recorded against the rule", bool(matching),
                     json.dumps(matching[0]["rule_results"])[:200])
        self.records["protection"] = {"site_id": site_id, "rule_id": rule, "blocked_status": 403, "allowed_status": 200,
                                      "rule_results": matching[0]["rule_results"]}
        self.site_id, self.rule_id = site_id, rule
        self.cert, self.cert_key = cert, key
        self.host = "rehearsal.example.com"

    def blocked(self, web):
        status, _ = self.public(web, "rehearsal.example.com", {"X-Rehearsal": "block"})
        assert status == 403, f"HTTP {status}"
        return True

    def backup_restore(self):
        project, overlay, mgmt, web, password, secrets_dir = self.install
        db = self.container(project, overlay, "db")
        dump = self.temp / "aegis-waf.dump"
        with open(dump, "wb") as handle:
            result = subprocess.run(["docker", "exec", db, "pg_dump", "-U", "aegis_waf", "-d", "aegis_waf", "-Fc"],
                                    stdout=handle, stderr=subprocess.PIPE)
        self.require("PostgreSQL backup produced", result.returncode == 0 and dump.stat().st_size > 0,
                     f"{dump.stat().st_size} bytes")
        bundle = self.api(mgmt, "/api/config-export", raw=True)
        self.require("configuration bundle exported", bundle[0][:1] == b"{", f"{len(bundle[0])} bytes")
        (self.temp / "config-bundle.json").write_bytes(bundle[0])
        key_copy = self.temp / "deployment-key"
        key_copy.mkdir(exist_ok=True)
        shutil.copyfile(secrets_dir / "encryption_key", key_copy / "encryption_key")
        self.records["backup"] = {"dump_bytes": dump.stat().st_size, "bundle_bytes": len(bundle[0]),
                                  "bundle_secrets_field": len(json.loads(bundle[0]).get("secrets", []))}

        # Restore into fresh volumes. The database dump is restored before the
        # app starts, then the app is started with the original deployment key
        # and the original secret files: a dump alone cannot recover the key.
        restore = self.project("restore")
        restore_secrets = self.temp / "restore-secrets"
        if not restore_secrets.exists():
            shutil.copytree(secrets_dir, restore_secrets)
        wrong = self.temp / "wrong-secrets"
        if not wrong.exists():
            shutil.copytree(secrets_dir, wrong)
            # The bootstrap script writes the deployment key read-only; relax the
            # copy so the rehearsal can replace it with a different key.
            os.chmod(wrong / "encryption_key", 0o600)
            (wrong / "encryption_key").write_text(secrets.token_urlsafe(32) + "\n")
            os.chmod(wrong / "encryption_key", 0o400)
        restore_overlay = self.overlay_for(self.args.image, wrong, project=restore)
        self.compose(restore, restore_overlay, "up", "--no-build", "--wait", "--wait-timeout", "180", "db")
        restore_db = self.container(restore, restore_overlay, "db")
        with open(dump, "rb") as handle:
            result = subprocess.run(["docker", "exec", "-i", restore_db, "pg_restore", "-U", "aegis_waf", "-d", "aegis_waf",
                                     "--no-owner", "--exit-on-error"], stdin=handle, capture_output=True, text=True)
        self.require("dump restores into fresh volumes", result.returncode == 0, first_line(result.stderr))
        # Start with a different key first: confidential columns must not serve.
        self.compose(restore, restore_overlay, "up", "--no-build", "--no-deps", "-d", "app")
        wrong_mgmt = f"http://127.0.0.1:{eventually(lambda: self.port(restore, restore_overlay, 'app', 9090))}"
        wrong_reachable = self._wait_status(f"{wrong_mgmt}/readyz")
        wrong_login = self._status_code(f"{wrong_mgmt}/api/login", {"username": "rehearsal-admin", "password": password})
        self.require("a different deployment key does not serve the restored secrets",
                     wrong_login != 200, f"readyz {wrong_reachable}, login {wrong_login}")
        self.records["restore"] = {"wrong_key_login": wrong_login, "wrong_key_readyz": wrong_reachable}
        # Now swap in the original key and confirm continuity.
        self.compose(restore, restore_overlay, "down", "--remove-orphans")
        restore_overlay = self.overlay_for(self.args.image, restore_secrets, project=restore)
        self.compose(restore, restore_overlay, "up", "--no-build", "--wait", "--wait-timeout", "180", "db", "upstream", "app")
        restore_mgmt = f"http://127.0.0.1:{self.port(restore, restore_overlay, 'app', 9090)}"
        restore_web = self.port(restore, restore_overlay, "app", 8080)
        self.csrf = ""
        self.jar.clear()
        eventually(lambda: self.api(restore_mgmt, "/readyz"))
        self.csrf = self.api(restore_mgmt, "/api/login", "POST", {"username": "rehearsal-admin", "password": password})["csrf"]
        policies = self.api(restore_mgmt, "/api/policies")
        sites = self.api(restore_mgmt, "/api/sites")
        rules = self.api(restore_mgmt, "/api/rules")
        audit = self.api(restore_mgmt, "/api/audit?limit=200")
        actions = {row.get("action") or "" for row in audit.get("rows", [])}
        activations = sorted(action for action in actions if action.startswith("rule.activated"))
        self.require("administrator access survives restore", bool(policies) and any(s["id"] == self.site_id for s in sites))
        self.require("rule configuration survives restore", any(r["id"] == self.rule_id for r in rules))
        self.require("audit continuity survives restore", bool(activations),
                     f"{len(actions)} distinct actions, rule activations: {activations}")
        eventually(lambda: self.blocked(restore_web))
        self.require("restored replica still enforces the synthetic rule", True, "HTTP 403")
        self.require("restored replica still allows the clean request",
                     self.public(restore_web, "rehearsal.example.com") == (200, UPSTREAM_BODY.encode()))
        self.records["restore"].update({"policies": len(policies), "sites": len(sites), "rules": len(rules),
                                        "audit_rows": len(audit.get("rows", [])), "enforced": True})
        self.restore = (restore, restore_overlay, restore_mgmt, restore_secrets)
        return restore, restore_overlay, restore_mgmt

    def _status_code(self, url, body=None):
        req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method="POST" if body else "GET",
                                     headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf"})
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            return 0

    def _wait_status(self, url, seconds=60):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            status = self._status(url)
            if status:
                return status
            time.sleep(0.5)
        return 0

    def upgrade(self):
        project = self.project("upgrade")
        self.ensure_image(self.args.previous)
        secrets_dir = self.secrets_dir("install")  # same fixture secrets; fresh volumes
        overlay = self.overlay_for(self.args.previous, secrets_dir, project=project)
        self.compose(project, overlay, "up", "--no-build", "--wait", "--wait-timeout", "180", "db", "upstream", "app")
        mgmt = f"http://127.0.0.1:{self.port(project, overlay, 'app', 9090)}"
        web = self.port(project, overlay, "app", 8080)
        self.csrf = ""
        self.jar.clear()
        eventually(lambda: self.api(mgmt, "/readyz"))
        password = secrets.token_urlsafe(32)
        self.api(mgmt, "/api/setup", "POST", {"username": "rehearsal-admin", "password": password,
                 "secret": (secrets_dir / "bootstrap_secret").read_text().strip()}, 201)
        self.csrf = self.api(mgmt, "/api/login", "POST", {"username": "rehearsal-admin", "password": password})["csrf"]
        marker = self.api(mgmt, "/api/address-objects", "POST", {"name": "upgrade-marker", "value": "172.16.0.0/12"})["id"]
        previous_revision = json.loads(run("docker", "image", "inspect", self.args.previous).stdout)[0]["Config"]["Labels"]["org.opencontainers.image.revision"]

        def swap(image, label):
            nonlocal mgmt, web, overlay
            overlay = self.overlay_for(image, secrets_dir, project=project)
            # Through the compose helper: a docker failure raises RuntimeError,
            # which main() records as a failed check instead of a traceback
            # (cleanup still runs in the finally block).
            self.compose(project, overlay, "up", "-d", "--no-build", "--no-deps", "--force-recreate", "app")
            mgmt = f"http://127.0.0.1:{eventually(lambda: self.port(project, overlay, 'app', 9090))}"
            web = self.port(project, overlay, "app", 8080)
            eventually(lambda: self.api(mgmt, "/readyz"), seconds=90)
            # Assert the swap on the container actually serving, not just on
            # what compose was asked to run: the running image ID and revision
            # label must match the pinned image this swap intended.
            running_id, running_revision = self.serving_image(project, overlay)
            intended = json.loads(run("docker", "image", "inspect", image).stdout)[0]
            intended_revision = (intended["Config"].get("Labels") or {}).get("org.opencontainers.image.revision", "")
            self.require(f"{label} serves the pinned image",
                         running_id == intended["Id"] and running_revision == intended_revision,
                         f"container {running_id[:19]} revision {running_revision[:12] or 'missing'}")
            self.jar.clear()
            self.csrf = self.api(mgmt, "/api/login", "POST", {"username": "rehearsal-admin", "password": password})["csrf"]
            objects = self.api(mgmt, "/api/address-objects")
            names = {o["name"] for o in objects}
            self.require(f"{label} keeps restored configuration", "upgrade-marker" in names, ",".join(sorted(names))[:120])
            return mgmt

        previous_serving = None
        try:
            swap(self.args.image, "upgrade to the candidate")
            upgraded = True
        except AssertionError as error:
            upgraded = False
            previous_serving = str(error)
        self.require("previous release upgrades in place", upgraded, previous_serving or "")
        rolled_back = True
        detail = previous_revision[:12]
        try:
            swap(self.args.previous, "rollback to the previous release")
        except AssertionError as error:
            rolled_back = False
            detail = str(error)
        self.check("previous release can be rolled back onto upgraded data", rolled_back,
                   detail if not rolled_back else f"previous revision {previous_revision[:12]} asserted on the serving container")
        if rolled_back:
            swap(self.args.image, "final state")
        self.records["upgrade"] = {"previous_digest": self.args.previous, "previous_revision": previous_revision,
                                   "upgraded": upgraded, "rollback_served": rolled_back, "serving_image_asserted": True,
                                   "rollback_detail": detail if not rolled_back else "previous release served the upgraded database"}

    def agent_boundary(self):
        project, overlay, mgmt, web, _, _ = self.install
        network = run("docker", "network", "ls", "--filter", f"label=com.docker.compose.project={project}",
                      "--format", "{{.Name}}").stdout.split()[0]
        subnet = json.loads(run("docker", "network", "inspect", network).stdout)[0]["IPAM"]["Config"][0]["Subnet"]
        obj = self.api(mgmt, "/api/address-objects", "POST", {"name": "Rehearsal agent sources", "value": subnet})["id"]
        self.api(mgmt, "/api/agent-access", "PUT", {"enabled": True})
        keys = {}
        for name, scopes in (("read", ["read"]), ("configuration", ["read", "configuration"]), ("enforce", ["read", "enforce"])):
            keys[name] = self.api(mgmt, "/api/agent-keys", "POST", {"name": f"Rehearsal {name}",
                "scopes": scopes, "allowed_addresses": {"object_ids": [obj], "group_ids": []}, "expires_in_days": 1}, 201)["api_key"]
        self.require("agent keys are shown once", all(keys.values()), "three keys issued")
        binary = self.temp / "rehearsal-mcp"
        run("go", "build", "-o", str(binary), "./tests/rehearsal-mcp", check=True)
        results = {}
        for scenario, key in (("read", "read"), ("scoped", "configuration"), ("receipt", "enforce")):
            # The bearer key travels in the environment, never argv, so it is
            # absent from local process listings.
            proc = run(str(binary), "-host", self.host, "-port", str(self.tls_port), "-ca", str(self.cert),
                       "-scenario", scenario, "-site-host", self.host,
                       "-block-header", "X-Rehearsal: block", "-block-path", "/rehearsal-block", check=False,
                       env={**os.environ, "AEGIS_REHEARSAL_BEARER_KEY": keys[key]})
            try:
                report = json.loads(proc.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                self.require(f"MCP {scenario} scenario ran", False, first_line(proc.stderr) or first_line(proc.stdout))
                continue
            results[scenario] = report
            for item in report["checks"]:
                self.check(f"MCP {scenario}: {item['name']}", item["ok"], "" if item["ok"] else item["detail"])
            if report["failed"]:
                raise AssertionError(f"MCP {scenario} boundary failed")
        enablement = self.api(mgmt, "/api/agent-access")
        self.records["agent"] = {"subnet": subnet, "enabled": enablement.get("enabled"),
                                 "scenarios": {name: {"failed": report["failed"], "checks": len(report["checks"])}
                                               for name, report in results.items()}}

    def tls_listener(self):
        """Start a second replica with native management TLS.

        Remote bearer authentication requires HTTPS, so the agent and metrics
        checks use the documented remote path rather than a loopback shortcut.
        """
        project, overlay, mgmt, web, _, secrets_dir = self.install
        self.tls_overlay = self.overlay_for(self.args.image, secrets_dir, extra={"app_tls": {
            "extends": {"file": str(ROOT / "compose.yaml"), "service": "app"},
            "image": self.args.image,
            "pull_policy": "never",
            "environment": {"MANAGEMENT_TLS": "true"},
            "ports": ["127.0.0.1:0:9090"],
        }}, project=project)
        self.compose(project, self.tls_overlay, "up", "--no-build", "--no-deps", "-d", "app_tls")
        port = eventually(lambda: self.port(project, self.tls_overlay, "app_tls", 9090))
        self.tls_port = port
        self.require("management TLS replica becomes ready", eventually(lambda: self.tls_status("/readyz")[0]) == 200,
                     f"HTTPS {port}")
        self.require("management TLS presents the stored certificate", self.tls_status("/api/me")[0] == 401,
                     "unauthenticated TLS management answers 401")
        self.records["management_tls"] = {"port_kind": "loopback", "readyz": 200, "anonymous_api": 401}

    def tls_status(self, path, method="GET", body=None, token=None):
        conn = http.client.HTTPSConnection(self.host, self.tls_port, timeout=20,
                                           context=ssl.create_default_context(cafile=str(self.cert)))
        conn._create_connection = lambda *args, **kw: socket.create_connection(("127.0.0.1", self.tls_port), timeout=20)
        with contextlib.closing(conn):
            headers = {"Content-Type": "application/json", "X-Requested-With": "aegis-waf"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            conn.request(method, path, body=None if body is None else json.dumps(body).encode(), headers=headers)
            response = conn.getresponse()
            payload = response.read()
            return response.status, payload, dict(response.getheaders())

    def metrics(self):
        project, overlay, mgmt, web, _, _ = self.install
        self.require("metrics require a credential", self._status(f"{mgmt}/metrics") == 401,
                     f"HTTP {self._status(f'{mgmt}/metrics')}")
        # Documented boundary: remote bearer scraping requires HTTPS, so the
        # same key over plaintext from a non-loopback peer is refused.
        plaintext = self._bearer_status(f"{mgmt}/metrics", self._read_key())
        self.require("plaintext remote scraping is refused for a bearer key", plaintext == 403, f"HTTP {plaintext}")
        tls_status, tls_body, tls_headers = self.tls_status("/metrics", token=self._read_key_value)
        self.require("a read key collects metrics over management TLS", tls_status == 200 and b"aegis_decisions_total" in tls_body,
                     f"HTTPS {tls_status}, {len(tls_body)} bytes")
        body, headers = self.api(mgmt, "/metrics", raw=True)
        self.require("an authenticated management session collects metrics", b"aegis_decisions_total" in body, f"{len(body)} bytes")
        self.require("metrics responses are not cached", headers.get("Cache-Control", "").startswith("no-store"),
                     headers.get("Cache-Control", "missing"))
        status, public_body = self.public(web, "rehearsal.example.com", path="/metrics")
        self.require("the public listener does not expose gateway metrics",
                     b"aegis_decisions_total" not in public_body and public_body == UPSTREAM_BODY.encode(), f"HTTP {status}")
        self.records["metrics"] = {"management_anonymous": 401, "management_bearer_plaintext": plaintext,
                                   "management_bearer_tls": tls_status,
                                   "management_authenticated": 200, "public_status": status,
                                   "gateway_metrics_on_public": False, "bytes": len(body)}

    def _bearer_status(self, url, token):
        req = urllib.request.Request(url)
        req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                return response.status
        except urllib.error.HTTPError as error:
            return error.code
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            return 0

    def _read_key(self):
        if getattr(self, "_read_key_value", None):
            return self._read_key_value
        project, overlay, mgmt, web, _, _ = self.install
        network = run("docker", "network", "ls", "--filter", f"label=com.docker.compose.project={project}",
                      "--format", "{{.Name}}").stdout.split()[0]
        subnet = json.loads(run("docker", "network", "inspect", network).stdout)[0]["IPAM"]["Config"][0]["Subnet"]
        obj = self.api(mgmt, "/api/address-objects", "POST", {"name": "Rehearsal metrics scraper", "value": subnet})["id"]
        self._read_key_value = self.api(mgmt, "/api/agent-keys", "POST", {"name": "Rehearsal metrics",
            "scopes": ["read"], "allowed_addresses": {"object_ids": [obj], "group_ids": []}, "expires_in_days": 1}, 201)["api_key"]
        return self._read_key_value

    def cleanup(self):
        """Remove only this run's containers, networks and volumes, by project label."""
        for project in self.projects:
            label = f"label=com.docker.compose.project={project}"
            containers = run("docker", "ps", "-aq", "--filter", label, check=False).stdout.split()
            if containers:
                run("docker", "rm", "-f", *containers, check=False)
            for kind, remove in (("network", "network"), ("volume", "volume")):
                items = run("docker", kind, "ls", "-q", "--filter", label, check=False).stdout.split()
                if items:
                    run("docker", remove, "rm", *items, check=False)
        shutil.rmtree(self.temp, ignore_errors=True)

    def finish(self):
        finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        report = {"rehearsal": "aegis-waf release gate", "started_at": self.started, "finished_at": finished,
                  "image": self.records.get("image", {}), "checks": self.checks,
                  "failed": sum(1 for c in self.checks if not c["ok"]), **{k: v for k, v in self.records.items() if k != "image"}}
        if self.args.report:
            Path(self.args.report).write_text(json.dumps(report, indent=2) + "\n")
            print(f"report: {self.args.report}", flush=True)
        return report


def first_line(text):
    text = (text or "").strip()
    return text.splitlines()[0][:300] if text else ""


def failure_summary(error):
    lines = [line.strip() for line in str(error).splitlines() if line.strip()]
    return " - ".join(lines[:2])[:300] if lines else type(error).__name__


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default=CANDIDATE)
    parser.add_argument("--previous", default=PREVIOUS)
    parser.add_argument("--workflow-url", default="https://github.com/nextgridit-team/Aegis-WAF/actions/runs/48125519063")
    parser.add_argument("--report", default="")
    parser.add_argument("--skip-upgrade", action="store_true")
    parser.add_argument("--skip-upgrade-data", action="store_true",
                        help="skip the real-data upgrade rehearsal")
    parser.add_argument("--upgrade-records", type=int, default=100000,
                        help="access records for the upgrade rehearsal; use a smaller count for pull requests")
    parser.add_argument("--skip-restore", action="store_true")
    parser.add_argument("--skip-mcp", action="store_true")
    args = parser.parse_args()
    rehearsal = Rehearsal(args)
    try:
        rehearsal.provenance()
        rehearsal.clean_install()
        rehearsal.protection()
        rehearsal.tls_listener()
        rehearsal.metrics()
        if not args.skip_mcp:
            rehearsal.agent_boundary()
        if not args.skip_restore:
            rehearsal.backup_restore()
        if not args.skip_upgrade:
            rehearsal.upgrade()
        if not args.skip_upgrade_data:
            UpgradeDataStep(rehearsal, UpgradeOptions(
                args.image, args.previous, args.upgrade_records)).run()
    except (AssertionError, RuntimeError, OSError) as error:
        rehearsal.report_failure(error)
        rehearsal.check("rehearsal completed", False, failure_summary(error))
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
