#!/usr/bin/env python3
"""Measure the README's install-to-first-block path (Scorecard: time to protect).

Starts from an empty home directory, runs the README one-line installer, then
performs the README's first-app steps through the same management HTTP
endpoints the dashboard calls: create the administrator, upload a synthetic
certificate, add an application, choose Start blocking, and send the README's
test request. Prints one JSON report with the total minutes, the step count
and each step's duration. Everything it creates (containers, volumes, network
and temporary folders) is removed on exit, including on failure.

The upstream application and a self-signed certificate for trial.example.com
are synthetic fixtures prepared before the timer starts; no public DNS, ACME
or live target is used. Docker, Docker Compose v2, curl, openssl and free
ports 80, 443 and 9090 on the host are needed.
"""
import http.cookiejar
import json
import os
import re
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
from datetime import datetime, timezone
from pathlib import Path

import test_networks

INSTALL_COMMAND = "curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh"
DASHBOARD = re.compile(r"Dashboard:\s+(https?)://(\[[^\]]+\]|[^:/]+):(\d+)/")
HOSTNAME = "trial.example.com"
UPSTREAM_IMAGE = "node:22-alpine"
UPSTREAM_BODY = "synthetic time-to-protect target"
ATTACK_PATH = "/?test=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
SSL_CONTEXT = ssl._create_unverified_context()


def dashboard_from_output(output):
    """Return the dashboard scheme, host and port printed by install.sh."""
    match = DASHBOARD.search(output)
    if match is None:
        raise AssertionError("no dashboard address in the install output")
    return match.group(1), match.group(2), match.group(3)


def redact(text, secret):
    """Remove a bootstrap secret from a captured message."""
    return text.replace(secret, "***") if secret else text


def summarize_steps(steps, total_seconds):
    """Return the step count and rounded minutes for the report."""
    return {"total_seconds": round(total_seconds, 2), "total_minutes": round(total_seconds / 60, 2), "steps_count": len(steps)}


def private_address():
    result = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=10, check=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            address = parts[parts.index("inet") + 1].split("/")[0]
            if not address.startswith("127."):
                return address
    raise AssertionError("no private IPv4 address found for the synthetic upstream")


def free_port(address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((address, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def run(command, cwd=None, env=None, timeout=900):
    return subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)


def docker(*args, cwd=None, timeout=180):
    result = run(["docker", *args], cwd=cwd, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed ({result.returncode}): {result.stderr[-600:]}")
    return result.stdout.strip()


def prepare_certificate(directory, hostname):
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    result = run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "2",
        "-subj", f"/CN={hostname}",
        "-addext", f"subjectAltName=DNS:{hostname}",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
        "-addext", "extendedKeyUsage=serverAuth",
    ], timeout=120)
    if result.returncode != 0:
        raise AssertionError(f"openssl failed: {result.stderr[-400:]}")
    return cert, key


def start_upstream(address, port):
    name = "aegis-ttpa-upstream-" + secrets.token_hex(4)
    docker("run", "-d", "--name", name, "--pull", "never", "-p", f"{address}:{port}:8000", UPSTREAM_IMAGE,
           "node", "-e", f"require('http').createServer((req,res)=>res.end({json.dumps(UPSTREAM_BODY)})).listen(8000,'0.0.0.0')")
    return name


def wait_for_upstream(address, port, timeout=30):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://{address}:{port}/", timeout=5) as response:
                status_code = response.getcode()
                if status_code == 200 and UPSTREAM_BODY.encode() in response.read():
                    return
        except OSError as error:
            last = error
        time.sleep(0.5)
    raise AssertionError(f"synthetic upstream did not answer: {last}")


def opener_for():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CONTEXT), urllib.request.HTTPCookieProcessor(jar))


def call(opener, method, url, payload=None, csrf=""):
    headers = {"X-Requested-With": "aegis-waf"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if csrf:
        headers["X-CSRF-Token"] = csrf
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(request, timeout=30) as response:
            return response.getcode(), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def install_readme(home_dir, fixture_dir, network_override):
    """Run the README install command and return its folder, dashboard base and secret."""
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["TMPDIR"] = str(fixture_dir)
    env = test_networks.compose_environment(
        env, network_override, "compose.yaml", "compose.management-tls.yaml")
    started = time.monotonic()
    result = run(["/bin/sh", "-c", INSTALL_COMMAND], cwd=home_dir, env=env, timeout=900)
    elapsed = round(time.monotonic() - started, 2)
    output = result.stdout + result.stderr
    install_dir = home_dir / "aegis-waf"
    if result.returncode != 0:
        scrubbed = re.sub(r"Setup code:\s+\S+", "Setup code: ***", output)
        raise AssertionError(f"README install failed ({result.returncode}): {scrubbed[-1200:]}")
    scheme, host, dashboard_port = dashboard_from_output(output)
    secret_file = install_dir / "secrets" / "bootstrap_secret"
    if not secret_file.is_file():
        raise AssertionError("install folder is missing secrets/bootstrap_secret")
    return install_dir, f"{scheme}://{host}:{dashboard_port}", secret_file.read_text(encoding="utf-8").strip(), elapsed


def create_administrator(opener, base, bootstrap_secret):
    status, page = call(opener, "GET", base + "/")
    if status != 200 or "<html" not in page.lower():
        raise AssertionError(f"dashboard page answered {status}")
    password = "scorecard " + secrets.token_urlsafe(18)
    status, body = call(opener, "POST", base + "/api/setup", {"username": "admin", "password": password, "secret": bootstrap_secret})
    if status != 201:
        raise AssertionError(f"account setup answered {status}: {redact(body[:300], bootstrap_secret)}")
    status, body = call(opener, "POST", base + "/api/login", {"username": "admin", "password": password})
    if status != 200:
        raise AssertionError(f"sign-in answered {status}: {body[:300]}")
    return json.loads(body).get("csrf", "")


def upload_certificate(opener, base, csrf, cert, key):
    status, body = call(opener, "POST", base + "/api/certificates", {
        "name": "Trial certificate",
        "chain_pem": cert.read_text(encoding="utf-8"),
        "private_key_pem": key.read_text(encoding="utf-8"),
    }, csrf)
    if status not in (200, 201):
        raise AssertionError(f"certificate upload answered {status}: {body[:300]}")
    return json.loads(body)["id"]


def create_application(opener, base, csrf, certificate_id, upstream):
    status, body = call(opener, "POST", base + "/api/sites", {
        "name": "Trial application",
        "hostnames": [HOSTNAME],
        "technologies": [],
        "upstream": upstream,
        "certificate_id": certificate_id,
        "redirect_https": False,
        "preserve_host": True,
        "enabled": True,
    }, csrf)
    if status not in (200, 201):
        raise AssertionError(f"application create answered {status}: {body[:400]}")
    return json.loads(body)["id"]


def wait_for_protected(opener, base, site_id, timeout=30):
    deadline = time.monotonic() + timeout
    state = ""
    while time.monotonic() < deadline:
        status, body = call(opener, "GET", base + "/api/sites")
        if status == 200:
            site = next((row for row in json.loads(body) if row.get("id") == site_id), None)
            state = ((site or {}).get("protection_status") or {}).get("state", "")
            if state == "protected":
                return
        time.sleep(0.5)
    raise AssertionError(f"application did not reach protected state (last {state!r})")


def start_blocking(opener, base, csrf, site_id):
    status, body = call(opener, "GET", base + "/api/policies")
    if status != 200:
        raise AssertionError(f"policy list answered {status}")
    revisions = [{"id": policy["id"], "revision": policy["revision"]} for policy in json.loads(body)]
    status, body = call(opener, "POST", base + f"/api/sites/{site_id}/protection/fix", {"action": "block", "revisions": revisions}, csrf)
    if status != 200:
        raise AssertionError(f"Start blocking answered {status}: {body[:300]}")
    wait_for_protected(opener, base, site_id)


def wait_for_block_page(timeout=30):
    deadline = time.monotonic() + timeout
    status_code = None
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request(f"http://127.0.0.1:80{ATTACK_PATH}", headers={"Host": HOSTNAME, "User-Agent": "Aegis-scorecard-ttpa"})
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
                status_code = response.getcode()
        except urllib.error.HTTPError as error:
            error.read()
            status_code = error.code
        if status_code == 403:
            return
        time.sleep(0.5)
    raise AssertionError(f"the README test request did not get the block page (last status {status_code})")


def installed_image(install_dir):
    app_container = docker("compose", "ps", "-q", "app", cwd=install_dir).splitlines()[0].strip()
    return {
        "reference": docker("inspect", "--format", "{{.Config.Image}}", app_container),
        "image_id": docker("inspect", "--format", "{{.Image}}", app_container),
        "source_revision": docker("inspect", "--format", "{{index .Config.Labels \"org.opencontainers.image.revision\"}}", app_container),
    }


def build_report(steps, total_seconds, image):
    return {
        "metric": "time_to_protect",
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": "python3 tests/time_to_protect.py",
        "install_command": INSTALL_COMMAND,
        **summarize_steps(steps, total_seconds),
        "steps": steps,
        "installed_image": image,
        "fixtures": {"upstream_image": UPSTREAM_IMAGE, "hostname": HOSTNAME, "certificate": "self-signed, generated before the timer"},
        "not_exercised": "public DNS delegation and ACME issuance (synthetic local host mapping and uploaded certificate)",
        "passed": True,
    }


def main():
    if shutil.which("docker") is None or shutil.which("curl") is None or shutil.which("openssl") is None:
        raise AssertionError("docker, curl and openssl are required")
    address = private_address()
    fixture_dir = Path(tempfile.mkdtemp(prefix="aegis-ttpa-fixture-"))
    home_dir = Path(tempfile.mkdtemp(prefix="aegis-ttpa-home-"))
    upstream_name = None
    install_dir = None
    steps = []
    network = test_networks.ComposeNetwork("aegis-waf", home_dir, filename="network.json")

    def cleanup():
        """Remove the installation, upstream and temporary folders this run created."""
        if install_dir is not None and install_dir.is_dir():
            run(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=install_dir, timeout=180)
        if upstream_name:
            run(["docker", "rm", "-f", upstream_name], timeout=120)
        # Only resources installed from this run's temporary home are removed:
        # the default project name aegis-waf is shared with every installation
        # on the host that uses the documented folder name.
        test_networks.cleanup_project("aegis-waf", owner_root=home_dir)

    unregister = test_networks.register_cleanup(cleanup)
    try:
        cert, key = prepare_certificate(fixture_dir, HOSTNAME)
        port = free_port(address)
        upstream_name = start_upstream(address, port)
        wait_for_upstream(address, port)
        started = time.monotonic()
        install_dir, base, bootstrap_secret, install_seconds = install_readme(
            home_dir, fixture_dir, network.path)
        steps.append({"name": "run the README install command", "seconds": install_seconds})

        opener = opener_for()
        step_started = time.monotonic()
        csrf = create_administrator(opener, base, bootstrap_secret)
        status, _ = call(opener, "GET", base + "/api/me")
        if status != 200:
            raise AssertionError(f"authenticated read answered {status}")
        steps.append({"name": "open the dashboard and create the administrator", "seconds": round(time.monotonic() - step_started, 2)})

        step_started = time.monotonic()
        certificate_id = upload_certificate(opener, base, csrf, cert, key)
        steps.append({"name": "upload the certificate", "seconds": round(time.monotonic() - step_started, 2)})

        step_started = time.monotonic()
        site_id = create_application(opener, base, csrf, certificate_id, f"http://{address}:{port}")
        steps.append({"name": "add the application", "seconds": round(time.monotonic() - step_started, 2)})

        step_started = time.monotonic()
        start_blocking(opener, base, csrf, site_id)
        steps.append({"name": "choose Start blocking", "seconds": round(time.monotonic() - step_started, 2)})

        step_started = time.monotonic()
        wait_for_block_page()
        steps.append({"name": "send the README test request and get the block page", "seconds": round(time.monotonic() - step_started, 2)})
        total_seconds = time.monotonic() - started
        print(json.dumps(build_report(steps, total_seconds, installed_image(install_dir)), indent=2))
    finally:
        unregister()
        cleanup()
        shutil.rmtree(home_dir, ignore_errors=True)
        shutil.rmtree(fixture_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, subprocess.SubprocessError, urllib.error.URLError, KeyError, json.JSONDecodeError) as failure:
        print(json.dumps({"metric": "time_to_protect", "passed": False, "error": str(failure)}, indent=2))
        sys.exit(1)
