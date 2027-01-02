#!/usr/bin/env python3
"""Build first: docker build -t aegis-waf:contract-benchmark .

Run: AEGIS_BENCHMARK_REPORT=/tmp/aegis-contract.json python3 tests/api-contract-benchmark.py [image]

Starts an isolated Compose project with one gateway on the bundled CRS
baseline and three example.com applications: one without a contract, one
with the contract in Observe and one with both enforcement classes set to
block. Measures the three conditions in mirrored phase order (baseline,
Observe, Block, Block, Observe, baseline) and writes the report to
AEGIS_BENCHMARK_REPORT. Removes only its own project on exit.
"""
import argparse
import http.client
import http.cookiejar
import importlib.util
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import test_networks

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "aegis-contract-" + secrets.token_hex(4)
UPSTREAM_BODY = b"container verified upstream"
REQUESTS = 12000
CONCURRENCY = 16
HOST_A = "container.example.com"
HOST_B = "container-b.example.com"
HOST_C = "container-c.example.com"
PHASE_SEQUENCE = (
    ("gateway_crs_baseline", HOST_A),
    ("gateway_contract_observe", HOST_B),
    ("gateway_contract_enforce", HOST_C),
    ("gateway_contract_enforce", HOST_C),
    ("gateway_contract_observe", HOST_B),
    ("gateway_crs_baseline", HOST_A),
)
CONTRACT = {
    "openapi": "3.0.3",
    "info": {"title": "Container benchmark", "version": "1"},
    "paths": {
        "/": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/healthy": {
            "get": {
                "parameters": [{"name": "Accept", "in": "header", "schema": {"type": "string", "enum": ["text/plain"]}}],
                "responses": {"200": {"description": "OK"}},
            }
        },
    },
}


def run(*args: str) -> subprocess.CompletedProcess[str]:
    """Run one command with a timeout, require success and return its captured result."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"Command failed: {args[0]} {args[1]}\n{result.stderr}")
    return result


def try_run(*args: str) -> subprocess.CompletedProcess[str]:
    """Run one command with a timeout and return its result even when it exits nonzero."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=600)
    if result.returncode < 0:
        raise RuntimeError(f"Command was killed by a signal: {args[0]} {args[1]}")
    return result


def eventually(fn, seconds: int = 120) -> None:
    """Retry fn until it stops raising, or fail after the bounded wait."""
    deadline = time.monotonic() + seconds
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            fn()
            return
        except (AssertionError, OSError, urllib.error.URLError, RuntimeError) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError("Timed out waiting for test condition") from last


def load_benchmark():
    """Import the shared latency client from the tests directory."""
    spec = importlib.util.spec_from_file_location("latency_benchmark", ROOT / "tests/latency-benchmark.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load tests/latency-benchmark.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_override(secret_dir: Path, image: str) -> dict:
    """Return the Compose override that binds the fixture to localhost ports."""
    return {
        "services": {
            "app": {"image": image, "pull_policy": "never"},
            "upstream": {
                "image": "node:22-alpine",
                "pull_policy": "if_not_present",
                "user": "10001:10001",
                "entrypoint": ["node"],
                "command": ["-e", "require('http').createServer((req,res)=>res.end('container verified upstream')).listen(8000,'0.0.0.0')"],
                "ports": ["127.0.0.1:0:8000"],
                "read_only": True,
                "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "healthcheck": {
                    "test": ["CMD", "node", "-e", "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                    "interval": "2s",
                    "timeout": "3s",
                    "retries": 30,
                },
            },
        },
        "secrets": {
            name: {"file": str(secret_dir / name)}
            for name in ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")
        },
    }


class GatewayApi:
    """Small management API client for the fixture's single gateway replica."""

    def __init__(self, management_port: int) -> None:
        self.base = f"http://127.0.0.1:{management_port}"
        self.csrf = ""
        self.client = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def call(self, path: str, method: str = "GET", body: dict | None = None, expected: int = 200) -> dict:
        """Send one management request and require the expected status."""
        request = urllib.request.Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf},
        )
        try:
            response = self.client.open(request, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = json.loads(response.read())
            if response.status != expected:
                raise AssertionError(f"{method} {path}: status {response.status}, want {expected}: {data}")
            return data


def canary(app_port: int, host: str, path: str, expected: int) -> None:
    """Send one canary request to the gateway for a hostname and check its status."""
    connection = http.client.HTTPConnection("127.0.0.1", app_port, timeout=5)
    try:
        connection.request("GET", path, headers={"Host": host, "User-Agent": "Aegis-benchmark", "Accept": "text/plain"})
        response = connection.getresponse()
        response.read()
        assert response.status == expected, f"{host}{path}: status {response.status}, want {expected}"
    finally:
        connection.close()


def create_certificate(api: GatewayApi, temp: Path) -> int:
    """Create a throwaway certificate so the fixture's sites can store one."""
    chain, key = temp / "chain.pem", temp / "key.pem"
    run(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(key), "-out", str(chain), "-days", "90", "-subj", "/CN=" + HOST_A,
        "-addext", f"subjectAltName=DNS:{HOST_A},DNS:{HOST_B},DNS:{HOST_C}",
        "-addext", "basicConstraints=critical,CA:FALSE",
    )
    return api.call("/api/certificates", "POST", {
        "name": "Contract benchmark",
        "chain_pem": chain.read_text(),
        "private_key_pem": key.read_text(),
    })["id"]


def create_site(api: GatewayApi, hostname: str, name: str, certificate_id: int) -> int:
    """Create one application bound to the fixture's upstream and hostname."""
    return api.call("/api/sites", "POST", {
        "name": name,
        "hostnames": [hostname],
        "upstream": "http://upstream:8000",
        "certificate_id": certificate_id,
        "redirect_https": False,
        "preserve_host": True,
        "enabled": True,
    })["id"]


def install_contracts(api: GatewayApi, observe_site: int, enforce_site: int) -> None:
    """Attach the contract to the Observe and Block applications and enforce Block."""
    for site in (observe_site, enforce_site):
        api.call(f"/api/sites/{site}/api-contract", "POST", {"document": CONTRACT}, 201)
    settings = api.call(f"/api/sites/{enforce_site}/api-contract/enforcement")
    api.call(f"/api/sites/{enforce_site}/api-contract/enforcement", "PUT", {
        "revision": settings["revision"],
        "schema_violations": "block",
        "undeclared_endpoints": "block",
        "exceptions": [],
    })


def prepare_applications(api: GatewayApi, app_port: int, temp: Path) -> tuple[int, int, int]:
    """Create the three applications, bind the CRS baseline and attach contracts."""
    certificate_id = create_certificate(api, temp)
    site_a = create_site(api, HOST_A, "Contract benchmark baseline", certificate_id)
    site_b = create_site(api, HOST_B, "Contract benchmark observe", certificate_id)
    site_c = create_site(api, HOST_C, "Contract benchmark enforce", certificate_id)
    baseline = next(policy for policy in api.call("/api/policies") if policy["built_in"])
    api.call(f"/api/policies/{baseline['id']}", "PUT", {
        "spec": baseline["spec"],
        "revision": baseline["revision"],
        "applications": [{"site_id": site, "source_cidrs": [], "priority": 10000} for site in (site_a, site_b, site_c)],
    })
    for host in (HOST_A, HOST_B, HOST_C):
        eventually(lambda host=host: canary(app_port, host, "/?q=%3Cscript%3Ealert(1)%3C/script%3E", 403))
    install_contracts(api, site_b, site_c)
    time.sleep(2.5)
    eventually(lambda: canary(app_port, HOST_C, "/not-declared", 403))
    canary(app_port, HOST_B, "/healthy", 200)
    canary(app_port, HOST_A, "/healthy", 200)
    eventually(
        lambda: any(
            entry["method"] == "GET" and entry["path"] == "/healthy" and entry["request_count"] > 0
            for entry in api.call(f"/api/sites/{site_b}/api-contract/endpoints")["endpoints"]
        ),
        seconds=20,
    )
    return site_a, site_b, site_c


def image_details(image: str) -> dict:
    """Return the measured image's identifier and source revision."""
    info = json.loads(run("docker", "image", "inspect", image).stdout)[0]
    return {
        "image_id": info["Id"],
        "source_revision": info["Config"].get("Labels", {}).get("org.opencontainers.image.revision", "local working tree"),
    }


def host_details() -> dict:
    """Return the measuring host's CPU model, CPU count, platform and load."""
    cpu = next(
        (line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")),
        platform.machine(),
    )
    return {
        "cpu_model": cpu,
        "available_cpus": len(os.sched_getaffinity(0)),
        "platform": platform.platform(),
        "load_average": list(os.getloadavg()),
    }


def measure_phases(app_port: int, benchmark) -> list[dict]:
    """Measure the six mirrored phases through the shared latency client."""
    phases = []
    for name, host in PHASE_SEQUENCE:
        phases.append({"name": name, "host": host, **benchmark.measure(app_port, REQUESTS, CONCURRENCY, host=host)})
    return phases


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser with its help text and example."""
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Example:\n  AEGIS_BENCHMARK_REPORT=/tmp/aegis-contract.json python3 tests/api-contract-benchmark.py aegis-waf:verification",
        usage="%(prog)s [-h] [--report PATH] [image]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("image", nargs="?", default="aegis-waf:verification", help="built gateway image to measure")
    parser.add_argument(
        "--report",
        default=os.environ.get("AEGIS_BENCHMARK_REPORT", "/tmp/aegis-contract-benchmark.json"),
        help="path for the JSON report (default: AEGIS_BENCHMARK_REPORT or /tmp/aegis-contract-benchmark.json)",
    )
    return parser


def parse_command_line(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse the image and the report path."""
    return build_parser().parse_args(argv)


def main() -> int:
    """Run the isolated benchmark fixture and write its report."""
    if len(sys.argv) == 1:
        build_parser().print_help()
        return 0
    args = parse_command_line()
    report_path = args.report
    image = args.image
    with tempfile.TemporaryDirectory(prefix="aegis-contract-benchmark-") as raw_temp:
        temp = Path(raw_temp)
        (temp / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", temp / "scripts/bootstrap-secrets.py")
        run(sys.executable, str(temp / "scripts/bootstrap-secrets.py"))
        secret_dir = temp / "secrets"
        overlay = temp / "override.json"
        overlay.write_text(json.dumps(build_override(secret_dir, image)))
        network = test_networks.ComposeNetwork(PROJECT, temp)
        env_old = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
        for key in env_old:
            os.environ[key] = "127.0.0.1:0"
        compose = ["docker", "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
                   "-f", str(network.path)]

        def dc(*args: str) -> subprocess.CompletedProcess[str]:
            if args and args[0] == "up":
                return network.retry(lambda: run(*compose, *args))
            return run(*compose, *args)

        def dc_try(*args: str) -> subprocess.CompletedProcess[str]:
            return try_run(*compose, *args)

        def service_port(service: str, internal: int) -> int:
            value = dc("port", service, str(internal)).stdout.strip()
            assert value.startswith("127.0.0.1:"), "Test port is not bound to localhost"
            return int(value.rsplit(":", 1)[1])

        try:
            dc("config", "--quiet")
            dc("up", "--no-build", "--wait", "--wait-timeout", "120", "db", "upstream", "app")
            api = GatewayApi(service_port("app", 9090))
            password = secrets.token_urlsafe(32)
            api.call("/api/setup", "POST", {
                "username": "benchmark-admin",
                "password": password,
                "secret": (secret_dir / "bootstrap_secret").read_text().strip(),
            }, 201)
            api.csrf = api.call("/api/login", "POST", {"username": "benchmark-admin", "password": password})["csrf"]
            app_port = service_port("app", 8080)
            prepare_applications(api, app_port, temp)
            report = {
                "image": image,
                "workload": "HTTP/1.1 keep-alive GET /healthy, small fixed body; interleaved phases in changing order",
                "phases": measure_phases(app_port, load_benchmark()),
                **image_details(image),
                "host": host_details(),
            }
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n")
            print("PASS: interleaved contract benchmark written to " + report_path, flush=True)
        except BaseException:
            print(dc_try("logs", "--no-color", "--tail", "30", "app").stdout, file=sys.stderr)
            raise
        finally:
            try:
                dc_try("down", "--volumes", "--remove-orphans")
            finally:
                test_networks.cleanup_project(PROJECT)
                for name, value in env_old.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value
    return 0


if __name__ == "__main__":
    sys.exit(main())
