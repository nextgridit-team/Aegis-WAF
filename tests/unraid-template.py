#!/usr/bin/env python3
"""Run the Unraid template's container options against Docker and an empty PostgreSQL.

Build an image first, for example:
  docker build -t aegis-waf:verification .
Run:
  python3 tests/unraid-template.py [image]

The script reads deploy/unraid/aegis-waf.xml, translates its ExtraParams and
Config entries into the same Docker options Unraid would pass, and starts the
image on an isolated network beside an empty PostgreSQL 18 container that is
not published to the network. It verifies first start, the generated /config
secrets, HTTPS sign-in, restart persistence, and stored data (account,
database row and /config files) after replacing the application container.
Only its own containers, network, volume and temporary folder are removed.
"""
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import unraid_template

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / unraid_template.TEMPLATE_PATH
IMAGE = sys.argv[1] if len(sys.argv) > 1 else "aegis-waf:verification"
POSTGRES_IMAGE = "postgres:18-alpine"
POSTGRES_USER = "aegis_waf"
POSTGRES_DB = "aegis_waf"
ADMIN_USER = "unraid-admin"
ADMIN_PASSWORD = secrets.token_urlsafe(24)
DB_PASSWORD = "Unraid-Test-" + secrets.token_urlsafe(8) + "!@#$%^&*()-_=+;:,.?"


def run(*args, check=True, timeout=120):
    """Run one command without a shell and a bounded timeout."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args[:3])}\n{result.stderr}")
    return result


def try_run(*args, timeout=60):
    """Best-effort cleanup command that never raises."""
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"warning: cleanup failed ({' '.join(args[:3])}): {error}", file=sys.stderr)
        return None
    if result.returncode:
        print(f"warning: cleanup failed ({' '.join(args[:3])}): {result.stderr.strip()}", file=sys.stderr)
    return result


def eventually(check, seconds=120, interval=0.5):
    """Retry check until it succeeds or the deadline expires."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
            last = AssertionError("condition returned a false value")
        except (AssertionError, OSError, RuntimeError, urllib.error.URLError,
                http.client.HTTPException, json.JSONDecodeError) as error:
            last = error
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for condition: {last}") from last


def docker_inspect(container):
    """Return the docker inspect object of one container."""
    result = run("docker", "inspect", container)
    return json.loads(result.stdout)[0]


def published_port(container, internal):
    """Return the loopback host port mapped to one container port."""
    value = run("docker", "port", container, f"{internal}/tcp").stdout.strip().splitlines()
    assert value and value[0].startswith("127.0.0.1:"), f"port {internal} is not loopback-published"
    return int(value[0].rsplit(":", 1)[1])


def wait_ready(port, seconds=180):
    """Wait until the management HTTPS listener answers /readyz with 200."""
    context = ssl._create_unverified_context()

    def probe():
        request = urllib.request.Request(f"https://127.0.0.1:{port}/readyz")
        with urllib.request.urlopen(request, timeout=10, context=context) as response:
            assert response.status == 200, f"readyz returned {response.status}"
            return True

    return eventually(probe, seconds=seconds)


def docker_exec(container, *args, check=True):
    """Run one command inside the application container."""
    return run("docker", "exec", container, *args, check=check, timeout=60)


def check_container_options(container, appdata, network):
    """Check the isolation, mounts and environment Unraid's template requested."""
    info = docker_inspect(container)
    host = info["HostConfig"]
    assert host["ReadonlyRootfs"] is True and host["Privileged"] is False
    assert host["CapDrop"] == ["ALL"]
    assert any(option.startswith("no-new-privileges") for option in host["SecurityOpt"])
    assert host["RestartPolicy"]["Name"] == "unless-stopped"
    assert info["Config"]["StopTimeout"] == 25
    assert host["LogConfig"]["Type"] == "json-file"
    assert host["LogConfig"]["Config"].get("max-size") == "100m"
    assert host["LogConfig"]["Config"].get("max-file") == "5"
    assert "/tmp" in host.get("Tmpfs", {})
    assert info["Config"]["User"] == "99:100"
    assert network in info["NetworkSettings"]["Networks"]
    assert "host" not in info["NetworkSettings"]["Networks"]
    mounts = [mount for mount in info["Mounts"] if mount["Destination"] == "/config"]
    assert len(mounts) == 1 and Path(mounts[0]["Source"]).resolve() == appdata.resolve() and mounts[0]["RW"] is True
    bindings = host["PortBindings"]
    for internal in ("8080", "8443", "9090"):
        assert f"{internal}/tcp" in bindings, f"missing published port {internal}"
        assert bindings[f"{internal}/tcp"][0]["HostIp"] == "127.0.0.1"
    environment = {item.split("=", 1)[0]: item.split("=", 1)[1] for item in info["Config"]["Env"] if "=" in item}
    assert environment.get("MANAGEMENT_TLS") == "auto"
    assert environment.get("DATABASE_HOST") == "aegis-db"
    assert environment.get("DATABASE_NAME") == POSTGRES_DB
    assert environment.get("DATABASE_USER") == POSTGRES_USER
    assert environment.get("DATABASE_PORT") == "5432"
    assert environment.get("DATABASE_PASSWORD") == DB_PASSWORD, "database password was not passed literally"
    assert docker_exec(container, "id", "-u").stdout.strip() == "99"
    assert docker_exec(container, "id", "-g").stdout.strip() == "100"
    docker_exec(container, "sh", "-c", "touch /tmp/probe && rm /tmp/probe")
    probe = docker_exec(container, "touch", "/etc/aegis-write-probe", check=False)
    assert probe.returncode != 0 and "Read-only file system" in probe.stderr
    secrets_stat = docker_exec(container, "stat", "-c", "%u %g %a", "/config/encryption_key", "/config/bootstrap_secret").stdout.splitlines()
    assert secrets_stat == ["99 100 600", "99 100 600"], f"unexpected /config secret modes: {secrets_stat}"
    print("PASS: template isolation flags, uid 99:100, read-only root, /tmp, /config mount, ports and literal database settings", flush=True)


def app_command(name, network, appdata):
    """Build the docker run arguments from the template's Config and ExtraParams."""
    spec = unraid_template.load_spec(TEMPLATE)
    args = ["docker", "run", "-d", "--name", name, "--network", network]
    args.extend(spec.extra_params)
    for entry in spec.configs:
        if entry.kind == "Path":
            assert entry.target == "/config", f"unsupported template path {entry.target}"
            args.extend(["-v", f"{appdata}:{entry.target}"])
        elif entry.kind == "Port":
            args.extend(["-p", f"127.0.0.1::{entry.target}"])
        elif entry.kind == "Variable":
            value = DB_PASSWORD if entry.target == "DATABASE_PASSWORD" else entry.default
            assert value or entry.target != "DATABASE_PASSWORD", "template has no runtime password value"
            assert value != "" or entry.required != "true", f"template variable {entry.target} has no value"
            args.extend(["-e", f"{entry.target}={value}"])
        else:
            raise AssertionError(f"unsupported template Config type: {entry.kind}")
    args.append(IMAGE)
    return args


class Api:
    """Small HTTPS management API client bound to one ephemeral port."""

    def __init__(self, port):
        self.port = port
        self.csrf = ""
        self.jar = http.cookiejar.CookieJar()
        self.context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def request(self, path, method="GET", body=None):
        request = urllib.request.Request(
            f"https://127.0.0.1:{self.port}{path}",
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json", "X-Requested-With": "aegis-waf", "X-CSRF-Token": self.csrf},
        )
        try:
            response = self.opener.open(request, timeout=40)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read()
            return response.status, response.headers, json.loads(data) if data else {}

    def expect(self, path, method="GET", body=None, status=200):
        actual, headers, data = self.request(path, method, body)
        assert actual == status, f"{path}: HTTP {actual}, expected {status}: {data}"
        return data, headers


def login(api):
    """Sign in and keep the session's CSRF token for later calls."""
    data, headers = api.expect("/api/login", "POST", {"username": ADMIN_USER, "password": ADMIN_PASSWORD})
    cookie = headers.get("Set-Cookie", "")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie, cookie
    api.csrf = data["csrf"]
    return data


def read_secret(container, name):
    """Read one generated secret file from inside the application container."""
    return docker_exec(container, "cat", f"/config/{name}").stdout.strip()


def create_network(name):
    """Create an isolated bridge network, using an explicit private subnet when pools are full."""
    last = None
    for _ in range(5):
        subnet = f"10.213.{secrets.randbelow(200) + 20}.0/24"
        result = run("docker", "network", "create", "--subnet", subnet, name, check=False, timeout=60)
        if result.returncode == 0:
            return
        last = result.stderr.strip()
        if "Pool overlaps" not in last and "already exists" not in last:
            break
    raise RuntimeError(f"docker network create failed: {last}")


def main():
    suffix = secrets.token_hex(4)
    network = f"aegis-unraid-{suffix}"
    db_name = f"aegis-db-{suffix}"
    volume = f"aegis-unraid-pg-{suffix}"
    containers = []
    network_created = False
    with tempfile.TemporaryDirectory(prefix="aegis-unraid-") as temp:
        appdata = Path(temp) / "appdata"
        appdata.mkdir(mode=0o777)
        os.chmod(appdata, 0o777)
        app_name = f"aegis-waf-{suffix}"
        try:
            create_network(network)
            network_created = True
            run("docker", "run", "-d", "--name", db_name, "--network", network,
                "--network-alias", "aegis-db", "--label", "aegis.test=unraid-template",
                "-e", f"POSTGRES_DB={POSTGRES_DB}", "-e", f"POSTGRES_USER={POSTGRES_USER}",
                "-e", f"POSTGRES_PASSWORD={DB_PASSWORD}", "-v", f"{volume}:/var/lib/postgresql",
                POSTGRES_IMAGE)
            containers.append(db_name)
            eventually(lambda: run("docker", "exec", db_name, "pg_isready", "-U", POSTGRES_USER, "-d", POSTGRES_DB, check=False).returncode == 0, seconds=120)
            db_ports = run("docker", "port", db_name, check=False, timeout=30)
            assert not db_ports.stdout.strip(), f"database port is published: {db_ports.stdout}"
            tables = run("docker", "exec", db_name, "psql", "-U", POSTGRES_USER, "-d", POSTGRES_DB, "-tAc",
                         "select count(*) from information_schema.tables where table_schema='public'").stdout.strip()
            assert tables == "0", f"database is not empty: {tables} tables"
            print("PASS: private network and empty unpublished PostgreSQL 18 container", flush=True)

            run(*app_command(app_name, network, appdata))
            containers.append(app_name)
            wait_ready(published_port(app_name, "9090"))
            check_container_options(app_name, appdata, network)
            assert (appdata / "encryption_key").exists() and (appdata / "bootstrap_secret").exists()
            setup_code = read_secret(app_name, "bootstrap_secret")
            key_hash = docker_exec(app_name, "sha256sum", "/config/encryption_key").stdout.split()[0]
            secret_hash = docker_exec(app_name, "sha256sum", "/config/bootstrap_secret").stdout.split()[0]
            print("PASS: first start with empty database creates /config secrets readable only by 99:100", flush=True)

            management_port = published_port(app_name, "9090")
            connection = http.client.HTTPConnection("127.0.0.1", management_port, timeout=10)
            try:
                connection.request("GET", "/")
                response = connection.getresponse()
                body = response.read().decode("utf-8", "replace")
                assert response.status == 308, f"plain HTTP returned {response.status}"
                assert response.getheader("Location") == f"https://127.0.0.1:{management_port}/", response.getheader("Location")
                assert "HTTPS" in body
            finally:
                connection.close()
            api = Api(management_port)
            api.expect("/api/setup", "POST", {"username": ADMIN_USER, "password": ADMIN_PASSWORD, "secret": setup_code}, status=201)
            login(api)
            me, _ = api.expect("/api/me")
            assert me.get("username") == ADMIN_USER, me
            site = api.expect("/api/sites", "POST", {
                "initial_policy_id": 0, "name": "Unraid test app", "hostnames": ["unraid.example.com"],
                "upstream": "http://192.0.2.10:8080", "enabled": True, "redirect_https": False,
            })[0]
            site_id = site["id"]
            print("PASS: first sign-in over native HTTPS and creating an application", flush=True)

            run("docker", "restart", app_name, timeout=120)
            management_port = published_port(app_name, "9090")
            wait_ready(management_port)
            api2 = Api(management_port)
            # Restore the cookie and CSRF token from the first session: sessions live in PostgreSQL.
            for cookie in list(api.jar):
                api2.jar.set_cookie(cookie)
            api2.csrf = api.csrf
            me, _ = api2.expect("/api/me")
            assert me.get("username") == ADMIN_USER, me
            sites, _ = api2.expect("/api/sites")
            assert any(item["id"] == site_id and item["name"] == "Unraid test app" for item in sites)
            assert docker_exec(app_name, "sha256sum", "/config/encryption_key").stdout.split()[0] == key_hash
            assert docker_exec(app_name, "sha256sum", "/config/bootstrap_secret").stdout.split()[0] == secret_hash
            print("PASS: restart keeps the sign-in session, stored application and /config secrets", flush=True)

            run("docker", "stop", app_name, timeout=60)
            run("docker", "rm", app_name)
            containers.remove(app_name)
            new_name = f"aegis-waf-new-{suffix}"
            run(*app_command(new_name, network, appdata))
            containers.append(new_name)
            new_port = published_port(new_name, "9090")
            wait_ready(new_port)
            check_container_options(new_name, appdata, network)
            assert docker_exec(new_name, "sha256sum", "/config/encryption_key").stdout.split()[0] == key_hash
            assert docker_exec(new_name, "sha256sum", "/config/bootstrap_secret").stdout.split()[0] == secret_hash
            api_new = Api(new_port)
            api_new.expect("/api/setup", "POST", {"username": "second-admin", "password": "second-password-long-enough", "secret": setup_code}, status=409)
            login(api_new)
            sites, _ = api_new.expect("/api/sites")
            assert any(item["id"] == site_id and item["name"] == "Unraid test app" for item in sites)
            print("PASS: a new container with the same /config and database keeps stored data and reuses the admin account", flush=True)

            logs = run("docker", "logs", new_name).stdout + run("docker", "logs", db_name).stdout
            assert setup_code not in logs and DB_PASSWORD not in logs and ADMIN_PASSWORD not in logs
            print("PASS: container logs do not contain the setup code, database password or administrator password", flush=True)
        except BaseException:
            for name in reversed(containers):
                output = try_run("docker", "logs", "--tail", "40", name)
                if output and output.stdout:
                    print(output.stdout, file=sys.stderr)
            raise
        finally:
            for name in reversed(containers):
                try_run("docker", "rm", "-f", "-v", name)
            try_run("docker", "volume", "rm", "-f", volume)
            if network_created:
                try_run("docker", "network", "rm", network)
    print("Unraid template container test passed", flush=True)


if __name__ == "__main__":
    main()
