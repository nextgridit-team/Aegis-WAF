#!/usr/bin/env python3
"""Verify the linux/arm64 image variant with PostgreSQL on an ARM host.

Run on a 64-bit ARM machine after pulling the image (by tag or digest):

    python3 tests/arm-image-smoke.py ghcr.io/nextgridit-team/aegis-waf@sha256:<digest>

Starts an isolated Compose project with the published image, a disposable
PostgreSQL volume and a fixture upstream on loopback ports. It checks the
running architecture is arm64, the container healthcheck and readiness, first
administrator sign-in, a proxied request, and a CRS-blocked attack with a
benign control. Only its own Compose project, volumes and secrets are removed.
"""
import argparse
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Callable, NoReturn

import dashboard_assets
import test_networks

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_BODY = b"arm verified upstream"
SITE_HOST = "arm.example.com"
COMMAND_TIMEOUT = 600
ATTACK_PATH = "/?q=%3Cscript%3Ealert(1)%3C/script%3E"
PROGRAM_PATH = "/usr/local/bin/aegis-waf"
SCAN_CHUNK_BYTES = 1 << 20


class FullHelpArgumentParser(argparse.ArgumentParser):
    """B2: any usage error prints the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def run(*args: str, timeout: int = COMMAND_TIMEOUT) -> subprocess.CompletedProcess:
    """Run one bounded command and raise when it fails."""
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (subprocess.SubprocessError, OSError) as exc:
        raise RuntimeError(f"Command failed to start: {args[0]} {args[1]}: {exc}") from exc
    if result.returncode:
        raise RuntimeError(f"Command failed: {args[0]} {args[1]}\n{result.stderr}")
    return result


def try_run(*args: str, timeout: int = COMMAND_TIMEOUT) -> subprocess.CompletedProcess:
    """Run one bounded best-effort command, reporting a failure without raising."""
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"warning: command failed to start: {args[0]} {args[1]}: {exc}", file=sys.stderr)
        return subprocess.CompletedProcess(args, 1, "", str(exc))
    if result.returncode:
        print(f"warning: command failed ({result.returncode}): {args[0]} {args[1]}", file=sys.stderr)
    return result


def eventually(step: Callable[[], object], seconds: int = 180) -> object:
    """Retry one check until it passes or the bounded wait ends."""
    deadline = time.monotonic() + seconds
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return step()
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError, http.client.HTTPException) as exc:
            last = exc
            time.sleep(0.5)
    raise AssertionError("Timed out waiting for condition") from last


class ComposeStack:
    """Isolated Compose project for one image on the local loopback ports."""

    def __init__(self, image: str, temp: Path):
        self.image = image
        self.temp = temp
        self.project = "aegis-arm-" + secrets.token_hex(4)
        self.secret_dir = temp / "secrets"
        self.env_old = {key: os.environ.get(key) for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH")}
        for key in self.env_old:
            os.environ[key] = "127.0.0.1:0"

    def prepare(self) -> None:
        """Create disposable secrets and the Compose overlay."""
        (self.temp / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts" / "bootstrap-secrets.py", self.temp / "scripts" / "bootstrap-secrets.py")
        run(sys.executable, str(self.temp / "scripts" / "bootstrap-secrets.py"))
        overlay = {
            "services": {
                "app": {"image": self.image, "pull_policy": "never"},
                "upstream": {
                    "image": "node:22-alpine",
                    "pull_policy": "if_not_present",
                    "user": "10001:10001",
                    "entrypoint": ["node"],
                    "command": [
                        "-e",
                        "require('http').createServer((req,res)=>res.end('arm verified upstream')).listen(8000,'0.0.0.0')",
                    ],
                    "read_only": True,
                    "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                    "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                    "healthcheck": {
                        "test": [
                            "CMD", "node", "-e",
                            "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))",
                        ],
                        "interval": "2s",
                        "timeout": "3s",
                        "retries": 30,
                    },
                },
            },
            "secrets": {
                name: {"file": str(self.secret_dir / name)}
                for name in ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")
            },
        }
        self.overlay = self.temp / "override.json"
        self.overlay.write_text(json.dumps(overlay))
        self.networks = test_networks.ComposeNetwork(self.project, self.temp)

    def compose(self, *args: str) -> subprocess.CompletedProcess:
        """Run one Compose command for this project, raising on failure."""
        command = ("docker", "compose", "-p", self.project, "-f", str(ROOT / "compose.yaml"),
                   "-f", str(self.overlay), "-f", str(self.networks.path), *args)
        if args and args[0] == "up":
            return self.networks.retry(lambda: run(*command))
        return run(*command)

    def compose_result(self, *args: str) -> subprocess.CompletedProcess:
        """Run one best-effort Compose command, reporting failure without raising."""
        return try_run(
            "docker", "compose", "-p", self.project, "-f", str(ROOT / "compose.yaml"),
            "-f", str(self.overlay), "-f", str(self.networks.path), *args,
        )

    def container(self, service: str) -> str:
        """Return the container id of one service."""
        identifier = self.compose("ps", "-a", "-q", service).stdout.strip()
        if not identifier:
            raise RuntimeError(f"Compose service {service} has no container")
        return identifier

    def port(self, service: str, internal: int) -> int:
        """Return the loopback port published for one container port."""
        value = self.compose("port", service, str(internal)).stdout.strip()
        if not value.startswith("127.0.0.1:"):
            raise AssertionError(f"{service} port is not bound to localhost: {value}")
        return int(value.rsplit(":", 1)[1])

    def cleanup(self) -> None:
        """Remove only this project and restore publish variables."""
        try:
            self.compose_result("down", "--volumes", "--remove-orphans")
        finally:
            test_networks.cleanup_project(self.project)
            for key, value in self.env_old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


class Management:
    """Cookie-aware management API client for one isolated deployment."""

    def __init__(self, port: int):
        self.port = port
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def call(self, path: str, method: str = "GET", body: object = None, expected: int = 200) -> object:
        """Send one JSON request and require the expected status."""
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "aegis-waf",
                "X-CSRF-Token": self.csrf,
            },
        )
        try:
            response = self.opener.open(request, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = json.loads(response.read())
            if response.status != expected:
                raise AssertionError(f"{path}: HTTP {response.status}, expected {expected}")
            return payload


def create_certificate(client: Management, temp: Path) -> int:
    """Create a disposable certificate and upload it through the API."""
    chain, key = temp / "chain.pem", temp / "key.pem"
    run(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(key), "-out", str(chain), "-days", "90", "-subj", f"/CN={SITE_HOST}",
        "-addext", f"subjectAltName=DNS:{SITE_HOST}", "-addext", "basicConstraints=critical,CA:FALSE",
    )
    uploaded = client.call(
        "/api/certificates", "POST",
        {"name": "ARM verification", "chain_pem": chain.read_text(), "private_key_pem": key.read_text()},
    )
    assert isinstance(uploaded, dict) and uploaded.get("id"), "certificate upload returned no id"
    return int(uploaded["id"])


def public_request(port: int, path: str = "/") -> tuple[int, bytes]:
    """Send one plain HTTP request to the public listener with the site Host."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", path, headers={"Host": SITE_HOST, "User-Agent": "Aegis-arm-check"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def check_architecture(stack: ComposeStack, container: str) -> str:
    """Assert the serving container runs a linux/arm64 image."""
    info = json.loads(run("docker", "inspect", container).stdout)[0]
    image = json.loads(run("docker", "image", "inspect", info["Image"]).stdout)[0]
    platform = f"{image['Os']}/{image['Architecture']}"
    if platform != "linux/arm64":
        raise AssertionError(f"serving image is {platform}, expected linux/arm64")
    machine = run("docker", "exec", container, "uname", "-m").stdout.strip()
    if machine not in ("aarch64", "arm64"):
        raise AssertionError(f"serving container reports machine {machine}, expected aarch64")
    return f"{platform} ({machine})"


def check_dashboard(stack: ComposeStack) -> None:
    """Verify the management console serves the built dashboard and the binary embeds no placeholder."""
    dashboard_assets.check_served_dashboard(stack.port("app", 9090))
    copy_and_scan_program_file(stack)


def copy_and_scan_program_file(stack: ComposeStack) -> None:
    """Copy the serving container's program file out and search the copy on the host.

    The copy is taken from the running container the stack serves, so the
    search reads the file the container actually runs and never executes
    inside it. The temporary copy is removed when this check ends, on every
    path.
    """
    container = stack.container("app")
    with tempfile.TemporaryDirectory(prefix="aegis-arm-scan-") as directory:
        copied = Path(directory) / "aegis-waf"
        try:
            run("docker", "cp", f"{container}:{PROGRAM_PATH}", str(copied))
        except RuntimeError as exc:
            raise RuntimeError(
                f"could not copy {PROGRAM_PATH} out of the serving container {container}: {exc}"
            ) from exc
        scan_program_file(copied)


def scan_program_file(path: Path) -> None:
    """Fail when the copied program file carries the dashboard placeholder marker.

    The file is searched on the host in bounded chunks, so the search never
    runs inside the container. A missing, empty or unreadable file fails with
    a clear message instead of passing as marker-free.
    """
    marker = dashboard_assets.PLACEHOLDER_MARKER.encode()
    total = 0
    carry = b""
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(SCAN_CHUNK_BYTES):
                total += len(chunk)
                window = carry + chunk
                if marker in window:
                    raise AssertionError("the release image embeds the dashboard placeholder")
                carry = window[-(len(marker) - 1):]
    except OSError as exc:
        raise RuntimeError(f"could not read the copied program file {path}: {exc}") from exc
    if total == 0:
        raise RuntimeError(f"the copied program file {path} is empty")


def check_health(stack: ComposeStack, client: Management) -> None:
    """Check the built-in healthcheck, liveness and readiness."""
    container = stack.container("app")
    run("docker", "exec", container, "aegis-waf", "healthcheck")
    live = eventually(lambda: client.call("/livez"))
    assert live == {"alive": True}, f"/livez returned {live}"
    ready = eventually(lambda: client.call("/readyz"))
    assert ready == {"ready": True}, f"/readyz returned {ready}"
    state = json.loads(run("docker", "inspect", container).stdout)[0]["State"]
    assert state["Health"]["Status"] == "healthy", f"health status is {state['Health']['Status']}"


def check_sign_in(client: Management, bootstrap_secret: str) -> str:
    """Create the first administrator and sign in through the API."""
    password = secrets.token_urlsafe(32)
    created = client.call(
        "/api/setup", "POST",
        {"username": "arm-admin", "password": password, "secret": bootstrap_secret}, 201,
    )
    assert isinstance(created, dict), "setup response is not an object"
    login = client.call("/api/login", "POST", {"username": "arm-admin", "password": password})
    client.csrf = login["csrf"]
    me = client.call("/api/me")
    assert me["username"] == "arm-admin", f"signed-in account is {me.get('username')}"
    return "arm-admin"


def check_proxy(client: Management, stack: ComposeStack, temp: Path) -> int:
    """Route a hostname through Aegis and verify the proxied response."""
    certificate_id = create_certificate(client, temp)
    site = client.call(
        "/api/sites", "POST",
        {
            "name": "ARM verification",
            "hostnames": [SITE_HOST],
            "upstream": "http://upstream:8000",
            "certificate_id": certificate_id,
            "redirect_https": False,
            "preserve_host": True,
            "enabled": True,
        },
    )
    site_id = int(site["id"])
    web = stack.port("app", 8080)

    def proxied() -> bool:
        status, body = public_request(web)
        assert status == 200 and body == UPSTREAM_BODY, f"HTTP {status}, body length {len(body)}"
        return True

    eventually(proxied)
    return site_id


def check_blocked_attack(client: Management, stack: ComposeStack, site_id: int) -> None:
    """Assign the baseline policy and verify CRS blocks an attack, allowing benign traffic."""
    policies = client.call("/api/policies")
    baseline = next((policy for policy in policies if policy.get("built_in")), None)
    assert baseline is not None, "built-in Baseline protection policy is missing"
    client.call(
        f"/api/policies/{baseline['id']}", "PUT",
        {
            "spec": baseline["spec"],
            "revision": baseline["revision"],
            "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000}],
        },
    )
    web = stack.port("app", 8080)

    def blocked() -> bool:
        status, _ = public_request(web, ATTACK_PATH)
        assert status == 403, f"attack canary returned HTTP {status}, expected 403"
        return True

    eventually(blocked)
    status, body = public_request(web, "/?q=ordinary")
    assert status == 200 and body == UPSTREAM_BODY, f"benign request returned HTTP {status}"
    print("PASS: baseline CRS policy blocks the attack canary (403) and allows the benign request", flush=True)


def run_checks(image: str) -> int:
    """Run the complete ARM image check against one image reference."""
    with tempfile.TemporaryDirectory(prefix="aegis-arm-") as directory:
        temp = Path(directory)
        stack = ComposeStack(image, temp)
        try:
            stack.prepare()
            stack.compose("config", "--quiet")
            stack.compose(
                "up", "--no-build", "--wait", "--wait-timeout", "240", "db", "upstream", "app",
            )
            container = stack.container("app")
            platform = check_architecture(stack, container)
            print(f"PASS: running image is {platform}", flush=True)
            client = Management(stack.port("app", 9090))
            check_dashboard(stack)
            print("PASS: management console serves the built dashboard and the image contains no placeholder", flush=True)
            check_health(stack, client)
            print("PASS: built-in healthcheck, /livez and /readyz are healthy", flush=True)
            bootstrap_secret = (stack.secret_dir / "bootstrap_secret").read_text().strip()
            username = check_sign_in(client, bootstrap_secret)
            print(f"PASS: first administrator setup and sign-in succeeded for {username}", flush=True)
            site_id = check_proxy(client, stack, temp)
            print(f"PASS: proxied request reached the fixture upstream for site {site_id}", flush=True)
            check_blocked_attack(client, stack, site_id)
            return 0
        except BaseException:
            logs = stack.compose_result("logs", "--no-color", "--tail", "40", "app").stdout
            print(logs, file=sys.stderr)
            raise
        finally:
            stack.cleanup()


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Check the linux/arm64 Aegis image with PostgreSQL on an ARM host.",
        epilog=(
            "Example:\n"
            "  docker pull ghcr.io/nextgridit-team/aegis-waf@sha256:<digest>\n"
            "  %(prog)s ghcr.io/nextgridit-team/aegis-waf@sha256:<digest>\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("image", help="pulled Aegis image reference to verify")
    return parser


def main() -> int:
    """Parse arguments, run the checks and report the exit code."""
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args()
    return run_checks(args.image)


if __name__ == "__main__":
    sys.exit(main())
