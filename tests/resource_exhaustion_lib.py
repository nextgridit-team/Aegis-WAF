"""Shared plumbing for the adversarial resource-exhaustion harness.

tests/resource-exhaustion.py runs connection-, parser-, detection- and
state-level attacks against an isolated Compose stack and measures what each
one costs: process memory, CPU, goroutines, file descriptors, the limit that
stopped it, concurrent legitimate-client latency, and whether the request
failed closed or reached the upstream. This module holds the stack fixture,
the management API session, the Prometheus scrape, the latency probe and the
small raw-socket helpers the attack cases share.
"""

import contextlib
import collections
import http.client
import http.cookiejar
import json
import math
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

import test_networks

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_ECHO = ROOT / "tests/resource_exhaustion_upstream.cjs"
SITE_HOST = "exhaustion.example.com"
STATE_HOST = "state.example.com"
ENGINES_HOST = "engines.example.com"
LEGIT_PATH = "/resource-exhaustion/legit?status=ok"
CANARY_MARKER = "aegis-canary-7f3a"
CANARY_PATH = "/?q=%3Cscript%3Ealert(1)%3C/script%3E"
METRIC_NAMES = (
    "process_resident_memory_bytes",
    "process_open_fds",
    "process_cpu_seconds_total",
    "process_start_time_seconds",
    "process_max_fds",
    "go_goroutines",
    "go_memstats_alloc_bytes",
)
SAMPLE_INTERVAL = 0.25


def run_command(command: list[str], timeout: int = 300) -> str:
    """Run a command, fail on a nonzero exit, and return its stdout."""
    result = subprocess.run([str(part) for part in command], text=True,
                            capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command[0]} {command[1] if len(command) > 1 else ''}\n{result.stderr[-2000:]}")
    return result.stdout


def eventually(probe, seconds: int = 120):
    """Retry probe until it returns without raising, then return its value."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return probe()
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError, KeyError) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError(f"condition did not converge in {seconds}s") from last


def percentile(sorted_values: list[float], fraction: float) -> float:
    """Nearest-rank percentile of a sorted non-empty list."""
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, math.ceil(len(sorted_values) * fraction) - 1))
    return round(sorted_values[index], 3)


def parse_metrics(text: str) -> dict[str, float]:
    """Extract the named process/runtime gauges from Prometheus text."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[0] in METRIC_NAMES:
            try:
                out[fields[0]] = float(fields[1])
            except ValueError:
                continue
    return out


def status_of(response: bytes) -> int:
    """Return the HTTP status code from raw response bytes, or 0."""
    head = response.split(b"\r\n", 1)[0].split()
    if len(head) >= 2 and head[0].startswith(b"HTTP/") and head[1].isdigit():
        return int(head[1])
    return 0


def response_reason(response: bytes) -> str:
    """Return the response status line for report detail, bounded and printable."""
    line = response.split(b"\r\n", 1)[0][:120]
    return line.decode("latin-1", "replace").strip()


class Stack:
    """One isolated Compose project: PostgreSQL, an echo upstream and Aegis.

    The project owns random localhost ports, temporary secrets and its own
    network. Only this project's containers, network and volume are removed by
    close(); nothing else on the host is touched.
    """

    def __init__(self, project: str, temp: Path, image: str) -> None:
        self.project = project
        self.temp = temp
        self.image = image
        self.secret_dir = temp / "secrets"
        self._env_old: dict[str, str | None] = {}
        self._ports: dict[tuple[str, int], int] = {}
        self.networks = test_networks.ComposeNetwork(project, temp)
        self.compose = ["docker", "compose", "-p", project]

    def write_fixture(self) -> None:
        """Write secrets, the Compose override file and pin localhost publishes."""
        scripts = self.temp / "scripts"
        scripts.mkdir()
        shutil.copyfile(ROOT / "scripts/bootstrap-secrets.py", scripts / "bootstrap-secrets.py")
        run_command(["python3", str(scripts / "bootstrap-secrets.py")], timeout=60)
        upstream_script = self.temp / "resource_exhaustion_upstream.cjs"
        shutil.copyfile(UPSTREAM_ECHO, upstream_script)
        upstream_script.chmod(0o644)
        override = {
            "services": {
                "app": {"image": self.image, "pull_policy": "never", "mem_limit": "2g"},
                "engines": {
                    "extends": {"file": str(ROOT / "compose.yaml"), "service": "app"},
                    "image": self.image, "pull_policy": "never", "mem_limit": "1g",
                    "profiles": ["engines"],
                    "environment": {"MANAGED_ENGINE_MEMORY": "134217728"},
                },
                "upstream": {
                    "image": "node:22-alpine", "pull_policy": "if_not_present", "user": "10001:10001",
                    "entrypoint": ["node"], "command": ["/echo/resource_exhaustion_upstream.cjs"],
                    "volumes": [f"{upstream_script}:/echo/resource_exhaustion_upstream.cjs:ro"],
                    "read_only": True, "tmpfs": ["/tmp:rw,noexec,nosuid,size=1m,mode=1777"],
                    "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                    "healthcheck": {
                        "test": ["CMD", "node", "-e", "fetch('http://127.0.0.1:8000').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"],
                        "interval": "2s", "timeout": "3s", "retries": 30,
                    },
                },
            },
            "secrets": {name: {"file": str(self.secret_dir / name)} for name in
                        ("database_url", "postgres_password", "encryption_key", "bootstrap_secret")},
        }
        overlay = self.temp / "override.json"
        overlay.write_text(json.dumps(override))
        for key in ("HTTP_PUBLISH", "HTTPS_PUBLISH", "MANAGEMENT_PUBLISH"):
            self._env_old[key] = os.environ.get(key)
            os.environ[key] = "127.0.0.1:0"
        self.compose += ["-f", str(ROOT / "compose.yaml"), "-f", str(overlay),
                         "-f", str(self.networks.path)]

    def dc(self, *args: str, timeout: int = 300) -> str:
        """Run one docker compose command against this project."""
        command = self.compose + list(args)
        if args and args[0] == "up":
            return self.networks.retry(
                lambda: run_command(command, timeout=timeout))
        return run_command(command, timeout=timeout)

    def container(self, service: str) -> str:
        """Return the container ID of one service in this project."""
        cid = self.dc("ps", "-a", "-q", service, timeout=60).strip()
        if not cid:
            raise RuntimeError(f"no container for service {service}")
        return cid

    def port(self, service: str, internal: int) -> int:
        """Return the random localhost port published for one container port."""
        cached = self._ports.get((service, internal))
        if cached is not None:
            return cached
        value = self.dc("port", service, str(internal), timeout=60).strip()
        if not value.startswith("127.0.0.1:"):
            raise AssertionError(f"test port is not bound to localhost: {value!r}")
        self._ports[(service, internal)] = int(value.rsplit(":", 1)[1])
        return self._ports[(service, internal)]

    def inspect(self, service: str) -> dict:
        """Return the container state needed to detect crashes and OOM kills."""
        data = json.loads(run_command(["docker", "inspect", self.container(service)], timeout=60))[0]
        state = data["State"]
        return {"running": bool(state.get("Running")), "restarts": int(data.get("RestartCount", 0)),
                "oom_killed": bool(state.get("OOMKilled")), "exit_code": int(state.get("ExitCode", 0))}

    def logs(self, service: str, tail: str = "all", since: str = "") -> str:
        """Return the container's stdout/stderr text, bounded by the request."""
        args = ["docker", "logs", self.container(service)]
        if tail != "all":
            args += ["--tail", tail]
        if since:
            args += ["--since", since]
        return run_command(args, timeout=120)

    def count_log_needle(self, service: str, needle: str, since: str = "") -> int:
        """Count occurrences of a substring in a log stream without keeping it in memory.

        Raises RuntimeError when docker logs exits nonzero, so a failed log read is
        a harness error and never a count of zero.
        """
        args = ["docker", "logs", self.container(service)]
        if since:
            args += ["--since", since]
        total = 0
        with tempfile.TemporaryFile() as errors, \
                subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors) as process:
            assert process.stdout is not None
            for chunk in iter(lambda: process.stdout.read(1 << 20), b""):
                total += chunk.count(needle.encode())
            try:
                returncode = process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
                raise RuntimeError(f"docker logs timed out after 60s for {service}") from None
            if returncode != 0:
                errors.seek(0)
                detail = errors.read(2000).decode("utf-8", "replace").strip()
                raise RuntimeError(f"docker logs failed ({returncode}): {detail}")
        return total

    def upstream_requests(self, since: str = "") -> list[dict]:
        """Parse the upstream echo's JSON request log lines."""
        output = self.logs("upstream", since=since)
        entries = []
        for line in output.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "exhaustion_id" in entry or entry.get("canary"):
                entries.append(entry)
        return entries

    def canary_count(self) -> int:
        """Count upstream log entries that carried the CRS canary marker."""
        return sum(1 for entry in self.upstream_requests() if entry.get("canary"))

    def close(self) -> None:
        """Remove only this project's containers, network and volumes; restore env."""
        try:
            self.dc("--profile", "engines", "down", "--volumes", "--remove-orphans", timeout=180)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"cleanup warning: {error}", file=sys.stderr)
        finally:
            test_networks.cleanup_project(self.project)
            for key, value in self._env_old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


@contextlib.contextmanager
def open_stack(image: str):
    """Yield a started Stack (db, upstream, app) and always tear it down."""
    project = "aegis-exhaustion-" + os.urandom(4).hex()
    with tempfile.TemporaryDirectory(prefix="aegis-exhaustion-") as temp:
        stack = Stack(project, Path(temp), image)
        try:
            stack.write_fixture()
            stack.dc("config", "--quiet", timeout=60)
            stack.dc("up", "--no-build", "--wait", "--wait-timeout", "180", "db", "upstream", "app")
            yield stack
        finally:
            stack.close()


class ManagementAPI:
    """Administrator session against one replica's management listener."""

    def __init__(self, stack: Stack, service: str = "app") -> None:
        self.stack = stack
        self.service = service
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def login(self, username: str, password: str) -> None:
        """Sign in and keep the CSRF token for later mutations."""
        data = self.request("POST", "/api/login", {"username": username, "password": password})
        self.csrf = str(data["csrf"])

    def request(self, method: str, path: str, body=None, expected: int = 200, service: str | None = None):
        """Call one JSON management route; raise when the status is not expected."""
        target = service or self.service
        payload = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.stack.port(target, 9090)}{path}", data=payload, method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf",
                     "X-CSRF-Token": self.csrf})
        try:
            response = self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as error:
            response = error
        with contextlib.closing(response):
            raw = response.read()
            if response.status != expected:
                raise AssertionError(f"{method} {path}: HTTP {response.status}, expected {expected} — {raw[:300]!r}")
            return json.loads(raw) if raw else None

    def metrics(self, service: str | None = None) -> dict[str, float]:
        """Scrape the replica's Prometheus endpoint and return the named gauges."""
        target = service or self.service
        url = f"http://127.0.0.1:{self.stack.port(target, 9090)}/api/metrics"
        with contextlib.closing(self.opener.open(urllib.request.Request(url), timeout=15)) as response:
            return parse_metrics(response.read().decode("utf-8", "replace"))


class AppTarget:
    """One measured Aegis replica: its published ports and the site host it serves."""

    def __init__(self, stack: Stack, service: str, host: str) -> None:
        self.stack = stack
        self.service = service
        self.host = host
        self.http_port = stack.port(service, 8080)
        self.https_port = stack.port(service, 8443)
        self.api_port = stack.port(service, 9090)


class LatencyProbe(threading.Thread):
    """Sends legitimate GETs to an Aegis replica while one attack runs."""

    def __init__(self, target: AppTarget, interval: float = 0.02) -> None:
        super().__init__(daemon=True)
        self.target = target
        self.interval = interval
        self.samples: list[float] = []
        self.errors: list[str] = []
        self._stop = threading.Event()

    def run(self) -> None:
        """Probe until stop() is called, reconnecting after a transport error."""
        conn = http.client.HTTPConnection("127.0.0.1", self.target.http_port, timeout=5)
        try:
            for _ in range(200000):
                started = time.perf_counter()
                try:
                    conn.request("GET", LEGIT_PATH, headers={
                        "Host": self.target.host, "User-Agent": "Aegis-legit-probe/1.0",
                        "Accept": "text/plain", "Connection": "keep-alive"})
                    response = conn.getresponse()
                    response.read()
                    if response.status != 200:
                        self.errors.append(f"HTTP {response.status}")
                    else:
                        self.samples.append((time.perf_counter() - started) * 1000)
                except (OSError, http.client.HTTPException) as error:
                    self.errors.append(type(error).__name__)
                    conn.close()
                    conn = http.client.HTTPConnection("127.0.0.1", self.target.http_port, timeout=5)
                if self._stop.wait(self.interval):
                    break
        finally:
            conn.close()

    def stop(self) -> None:
        """Ask the probe thread to finish its current request and exit."""
        self._stop.set()

    def summary(self) -> dict:
        """Return count, errors, error kinds and latency percentiles in milliseconds."""
        ordered = sorted(self.samples)
        return {
            "legit_requests": len(self.samples),
            "legit_errors": len(self.errors),
            "legit_error_kinds": dict(collections.Counter(self.errors).most_common(3)),
            "legit_p50_ms": percentile(ordered, 0.50),
            "legit_p95_ms": percentile(ordered, 0.95),
            "legit_p99_ms": percentile(ordered, 0.99),
            "legit_max_ms": percentile(ordered, 1.0),
        }


class AttackWindow:
    """Measures one attack: peak resources, legit latency and process identity."""

    def __init__(self, target: AppTarget, api: ManagementAPI) -> None:
        self.target = target
        self.api = api

    def _collect(self, samples: list[dict[str, float]], stop: threading.Event) -> None:
        """Poll the replica's metrics until stop is set, keeping every sample."""
        while not stop.wait(SAMPLE_INTERVAL):
            try:
                samples.append(self.api.metrics(self.target.service))
            except (OSError, urllib.error.URLError, AssertionError):
                break

    def run(self, attack) -> dict:
        """Run attack(), then return measured resources, latency and restart facts."""
        self._sample_started = time.monotonic()
        self._before = self.api.metrics(self.target.service)
        probe = LatencyProbe(self.target)
        samples: list[dict[str, float]] = []
        stop = threading.Event()
        sampler = threading.Thread(target=self._collect, args=(samples, stop), daemon=True)
        probe.start()
        sampler.start()
        started = time.monotonic()
        error = None
        self._observation: dict = {}
        try:
            observed = attack()
            self._observation = observed if isinstance(observed, dict) else {"detail": str(observed)}
        except Exception as failure:  # recorded on the row, and the verdict reports it
            error = f"{type(failure).__name__}: {failure}"
        finally:
            elapsed = time.monotonic() - started
            stop.set()
            sampler.join(timeout=15)
            probe.stop()
            probe.join(timeout=15)
        self._samples = samples
        self._elapsed = elapsed
        self._after = self.api.metrics(self.target.service)
        self._window_s = time.monotonic() - self._sample_started
        return self._summarize(probe, error)

    def _summarize(self, probe: LatencyProbe, error: str | None) -> dict:
        """Build the measured-resource part of one result row."""
        before, after, elapsed = self._before, self._after, self._elapsed
        merged = [before] + self._samples + [after]
        peak = lambda name: max((sample.get(name, 0.0) for sample in merged), default=0.0)
        memory = peak("process_resident_memory_bytes")
        cpu = float(after.get("process_cpu_seconds_total", 0.0)) - float(before.get("process_cpu_seconds_total", 0.0))
        restart = abs(float(before.get("process_start_time_seconds", 0.0)) - float(after.get("process_start_time_seconds", 0.0))) > 1.0
        out = {
            "elapsed_s": round(elapsed, 2),
            "rss_before_mb": round(before.get("process_resident_memory_bytes", 0.0) / 1048576, 1),
            "rss_after_mb": round(after.get("process_resident_memory_bytes", 0.0) / 1048576, 1),
            "peak_rss_mb": round(memory / 1048576, 1),
            "peak_goroutines": int(peak("go_goroutines")),
            "peak_fds": int(peak("process_open_fds")),
            "cpu_seconds": round(cpu, 3),
            "cpu_cores_peak": round(cpu / self._window_s, 3) if self._window_s > 0 else 0.0,
            "restart_detected": restart,
            "attack_error": error,
            "observation": self._observation,
        }
        out.update(probe.summary())
        return out


class HTTPClient:
    """Small keep-alive-capable HTTP/1.1 client bound to one replica port."""

    def __init__(self, port: int, host: str, timeout: float = 15.0) -> None:
        self.port = port
        self.host = host
        self.timeout = timeout

    def get(self, path: str, headers: dict | None = None) -> tuple[int, bytes]:
        """Send one GET with host and merge headers; returns status and body."""
        return self.request("GET", path, None, headers)

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None) -> tuple[int, bytes]:
        """Send one request on a fresh connection, returning status and body."""
        merged = {"Host": self.host, "User-Agent": "Aegis-resource-exhaustion/1.0",
                  "Accept": "*/*", "Connection": "close"}
        merged.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=merged)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()


def raw_exchange(port: int, payload: bytes, timeout: float = 20.0, read_limit: int = 65536) -> tuple[int, bytes]:
    """Write raw bytes to a TCP port and read the response until EOF or timeout."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        total = 0
        try:
            while total < read_limit:
                chunk = sock.recv(min(16384, read_limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except (socket.timeout, OSError):
            # A read timeout or reset ends this response: whatever arrived is all there is.
            return status_of(b"".join(chunks)), b"".join(chunks)
    return status_of(b"".join(chunks)), b"".join(chunks)


def tls_context() -> ssl.SSLContext:
    """Client TLS context for the harness's own self-signed site certificate."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def open_tls(port: int, host: str, timeout: float = 10.0, alpn: list[str] | None = None) -> ssl.SSLSocket:
    """Open a TLS connection to 127.0.0.1:port with SNI host."""
    context = tls_context()
    if alpn:
        context.set_alpn_protocols(alpn)
    return context.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=timeout),
                               server_hostname=host)


def self_signed_files(hosts: list[str], directory: Path) -> tuple[Path, Path]:
    """Generate one self-signed certificate/key pair covering the test hostnames."""
    if not hosts:
        raise ValueError("at least one hostname is needed for a test certificate")
    cert, key = directory / "cert.pem", directory / "key.pem"
    alt_names = ",".join(f"DNS:{host}" for host in hosts)
    run_command([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "90", "-subj", f"/CN={hosts[0]}",
        "-addext", f"subjectAltName={alt_names}", "-addext", "basicConstraints=critical,CA:FALSE",
    ], timeout=60)
    return cert, key
