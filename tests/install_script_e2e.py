#!/usr/bin/env python3
"""End-to-end check for install.sh on a Linux machine with Docker.

Installs Aegis twice with real containers, opens the dashboard and signs in
through the private network address over HTTPS, proves a second run changes
nothing, proves a computer that only has a public address keeps the dashboard
on localhost, checks a busy port, and checks an existing database volume
without keys. It removes every container, volume and folder it creates.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

import test_networks

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
IMAGE = "ghcr.io/nextgridit-team/aegis-waf"
SSL_CONTEXT = ssl._create_unverified_context()
DASHBOARD = re.compile(r"Dashboard:\s+(https?)://(\[[^\]]+\]|[^:/]+):(\d+)/")


def log(message):
    print(f"[install-e2e] {message}", flush=True)


def run(command, cwd=None, env=None, timeout=120):
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def checked(command, cwd=None, env=None, timeout=120):
    result = run(command, cwd=cwd, env=env, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def docker(*args, cwd=None, check=True):
    result = run(["docker", *args], cwd=cwd, timeout=180)
    if check and result.returncode != 0:
        raise AssertionError(
            f"docker {' '.join(args)} failed ({result.returncode})\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def free_ports(count):
    ports = []
    while len(ports) < count:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        if port not in ports:
            ports.append(port)
    return ports


def is_private(address):
    parts = [int(part) for part in address.split(".")]
    return (
        parts[0] == 10
        or (parts[0] == 172 and 16 <= parts[1] <= 31)
        or (parts[0] == 192 and parts[1] == 168)
    )


def private_interface_address():
    result = run(["ip", "-4", "addr", "show"])
    if result.returncode != 0:
        return None
    iface = ""
    for line in result.stdout.splitlines():
        header = re.match(r"^\d+:\s+([^:@]+)", line)
        if header:
            iface = header.group(1)
            continue
        match = re.match(r"^\s+inet\s+([0-9.]+)/", line)
        if not match or iface.startswith(("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "podman")):
            continue
        address = match.group(1)
        if is_private(address):
            return address
    return None


def ensure_private_address():
    address = private_interface_address()
    if address:
        return address, False
    log("no private address found; adding a temporary dummy interface")
    for command in (
        ["sudo", "-n", "ip", "link", "add", "aegis-e2e0", "type", "dummy"],
        ["sudo", "-n", "ip", "addr", "add", "192.168.250.10/24", "dev", "aegis-e2e0"],
        ["sudo", "-n", "ip", "link", "set", "aegis-e2e0", "up"],
    ):
        result = run(command)
        if result.returncode != 0:
            raise AssertionError(f"could not create a private test interface: {result.stderr}")
    address = private_interface_address()
    if not address:
        raise AssertionError("no private network address is available for the network HTTPS check")
    return address, True


def check_bundle(directory):
    secrets_dir = Path(directory) / "secrets"
    if not secrets_dir.is_dir():
        raise AssertionError(f"{secrets_dir} is missing")
    if stat.S_IMODE(secrets_dir.stat().st_mode) != 0o700:
        raise AssertionError("secrets directory is not 0700")
    names = sorted(path.name for path in secrets_dir.iterdir())
    expected = ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"]
    if names != expected:
        raise AssertionError(f"secret files are {names}, expected {expected}")
    values = {}
    for name in names:
        path = secrets_dir / name
        if stat.S_IMODE(path.stat().st_mode) != 0o444:
            raise AssertionError(f"{name} is not 0444")
        text = path.read_text(encoding="utf-8")
        if not text.endswith("\n") or text.count("\n") != 1:
            raise AssertionError(f"{name} is not one newline-terminated value")
        values[name] = text[:-1]
    if not re.fullmatch(r"[0-9a-f]{64}", values["postgres_password"]):
        raise AssertionError("postgres_password is not 64 lowercase hex characters")
    expected_url = f"postgres://aegis_waf:{values['postgres_password']}@db:5432/aegis_waf?sslmode=disable"
    if values["database_url"] != expected_url:
        raise AssertionError("database_url does not embed the generated password as expected")
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", values["encryption_key"]):
        raise AssertionError("encryption_key is not base64 of 32 bytes")
    if len(base64.b64decode(values["encryption_key"], validate=True)) != 32:
        raise AssertionError("encryption_key does not decode to 32 bytes")
    if not re.fullmatch(r"[A-Za-z0-9_-]{64}", values["bootstrap_secret"]):
        raise AssertionError("bootstrap_secret is not 64 URL-safe characters")
    return values


def read_env(directory):
    values = {}
    for line in (Path(directory) / ".env").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def snapshot(directory):
    items = {}
    for path in sorted(Path(directory).rglob("*")):
        rel = str(path.relative_to(directory))
        mode = stat.S_IMODE(path.stat().st_mode)
        if path.is_dir():
            items[rel] = ("dir", mode)
        else:
            items[rel] = ("file", mode, hashlib.sha256(path.read_bytes()).hexdigest())
    return items


def install(*args, env=None, timeout=900):
    return run(["/bin/sh", str(SCRIPT), *args], env=env, timeout=timeout)


def dashboard_address(output):
    match = DASHBOARD.search(output)
    if match is None:
        raise AssertionError(f"no dashboard address in output:\n{output}")
    return match.group(1), match.group(2), match.group(3)


def opener_for():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=SSL_CONTEXT),
        urllib.request.HTTPCookieProcessor(jar),
    )
    return opener, jar


def request(opener, method, url, payload=None):
    headers = {"X-Requested-With": "aegis-waf"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def container_id(directory):
    app = docker("compose", "ps", "-q", "app", cwd=directory).splitlines()
    if not app or not app[0].strip():
        raise AssertionError("the app container is not running")
    return app[0].strip()


def container_health(identifier):
    return docker("inspect", "--format", "{{.State.Health.Status}}", identifier)


def published_management_binding(identifier):
    raw = docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", identifier)
    ports = json.loads(raw)
    bindings = ports.get("9090/tcp", [])
    if not bindings:
        raise AssertionError("the management port is not published")
    return bindings[0].get("HostIp", ""), bindings[0].get("HostPort", "")


def main():
    if sys.platform != "linux":
        raise AssertionError("the end-to-end install check runs on Linux")
    if shutil.which("docker") is None:
        raise AssertionError("docker is required for the end-to-end install check")
    checked(["docker", "info"])
    checked(["docker", "compose", "version"])
    log("docker and compose are available")

    lan_address, dummy_created = ensure_private_address()
    log(f"private network address for the test: {lan_address}")

    base = Path(tempfile.mkdtemp(prefix="aegis-install-e2e-"))
    installs = []
    orphan_volume = None

    def cleanup():
        """Remove the installations, volumes, dummy link and folder this run created."""
        for directory in installs:
            if directory.is_dir() and ((directory / "compose.yaml").is_file() or (directory / ".env").is_file()):
                run(["docker", "compose", "down", "-v", "--remove-orphans"], cwd=directory, timeout=180)
            # The project names come from the folder names install-one and so
            # on, so only resources installed under this run's base folder are
            # removed.
            test_networks.cleanup_project(directory.name, owner_root=base)
        if orphan_volume:
            run(["docker", "volume", "rm", orphan_volume], timeout=60)
        if dummy_created:
            run(["sudo", "-n", "ip", "link", "del", "aegis-e2e0"], timeout=60)
        shutil.rmtree(base, ignore_errors=True)

    unregister = test_networks.register_cleanup(cleanup)
    try:
        p_http, p_https, p_mgmt, p2_http, p2_https, p2_mgmt, p3_http, p3_https = free_ports(8)

        directory = base / "install-one"
        installs.append(directory)
        network_one = test_networks.ComposeNetwork(directory.name, base,
                                                   filename="network-install-one.json")
        env_one = test_networks.compose_environment(os.environ, network_one.path,
                                                    "compose.yaml", "compose.management-tls.yaml")
        log("first installation (default: latest, dashboard on the local network over HTTPS)")
        first = install(
            "--dir", str(directory),
            "--http-port", str(p_http),
            "--https-port", str(p_https),
            "--management-port", str(p_mgmt),
            env=env_one,
            timeout=900,
        )
        if first.returncode != 0:
            raise AssertionError(f"first install failed:\nstdout:\n{first.stdout}\nstderr:\n{first.stderr}")
        scheme, host, port = dashboard_address(first.stdout)
        if scheme != "https" or host != lan_address or port != str(p_mgmt):
            raise AssertionError(f"unexpected dashboard address {scheme}://{host}:{port}; private address is {lan_address}")
        if "certificate warning" not in first.stdout:
            raise AssertionError("the certificate warning sentence is missing")
        values = check_bundle(directory)
        if f"Setup code: {values['bootstrap_secret']}" not in first.stdout:
            raise AssertionError("the printed setup code does not match secrets/bootstrap_secret")
        env_values = read_env(directory)
        if env_values.get("AEGIS_IMAGE") != f"{IMAGE}:latest":
            raise AssertionError(f"unexpected image {env_values.get('AEGIS_IMAGE')}")
        if env_values.get("COMPOSE_FILE") != "compose.yaml:compose.management-tls.yaml":
            raise AssertionError("COMPOSE_FILE does not include the management TLS overlay")
        if env_values.get("MANAGEMENT_PUBLISH") != f"{lan_address}:{p_mgmt}":
            raise AssertionError(f"unexpected management publish {env_values.get('MANAGEMENT_PUBLISH')}")
        overlay = (directory / "compose.management-tls.yaml").read_text(encoding="utf-8")
        if 'MANAGEMENT_TLS: "auto"' not in overlay:
            raise AssertionError("the management TLS overlay does not set MANAGEMENT_TLS auto")
        app = container_id(directory)
        health = container_health(app)
        if health != "healthy":
            raise AssertionError(f"the app container is {health}, not healthy")
        bind_ip, bind_port = published_management_binding(app)
        if bind_ip != lan_address or bind_port != str(p_mgmt):
            raise AssertionError(f"management is published on {bind_ip}:{bind_port}, expected {lan_address}:{p_mgmt}")

        log("opening the dashboard and signing in through the network address over HTTPS")
        opener, jar = opener_for()
        status, page = request(opener, "GET", f"https://{lan_address}:{p_mgmt}/")
        if status != 200 or "<html" not in page.lower():
            raise AssertionError(f"dashboard page failed: {status}\n{page[:500]}")
        status, body = request(opener, "GET", f"https://{lan_address}:{p_mgmt}/readyz")
        if status != 200:
            raise AssertionError(f"readyz over the network address answered {status}: {body}")
        password = "install e2e " + secrets.token_urlsafe(12)
        status, body = request(
            opener, "POST", f"https://{lan_address}:{p_mgmt}/api/setup",
            {"username": "admin", "password": password, "secret": values["bootstrap_secret"]},
        )
        if status != 201:
            raise AssertionError(f"setup with the generated bootstrap secret answered {status}: {body}")
        status, body = request(
            opener, "POST", f"https://{lan_address}:{p_mgmt}/api/login",
            {"username": "admin", "password": password},
        )
        if status != 200:
            raise AssertionError(f"sign-in over the network HTTPS address answered {status}: {body}")
        status, body = request(opener, "GET", f"https://{lan_address}:{p_mgmt}/api/me")
        if status != 200 or '"username"' not in body:
            raise AssertionError(f"authenticated read after sign-in answered {status}: {body}")
        if not any(cookie.secure for cookie in jar):
            raise AssertionError("the sign-in cookie was not marked Secure")
        log("dashboard opened and sign-in worked over the network HTTPS address")

        log("the printed update command starts the newest build of the tag and keeps keys, settings and data")
        update_line = None
        for line in first.stdout.splitlines():
            if "docker compose up -d --pull always --no-deps --wait app" in line:
                update_line = line.strip()
                break
        if update_line is None:
            raise AssertionError(f"the update command is missing from the install output:\n{first.stdout}")
        before_update = snapshot(directory)
        settings_before = read_env(directory)
        updated = run(["/bin/sh", "-c", update_line], env=env_one, timeout=900)
        if updated.returncode != 0:
            raise AssertionError(f"the update command failed:\nstdout:\n{updated.stdout}\nstderr:\n{updated.stderr}")
        if snapshot(directory) != before_update:
            raise AssertionError("the update command changed files in the installation folder")
        if read_env(directory) != settings_before:
            raise AssertionError("the update command changed the settings in .env")
        app = container_id(directory)
        if container_health(app) != "healthy":
            raise AssertionError("the app container is not healthy after the update command")
        latest_id = docker("image", "inspect", "--format", "{{.Id}}", f"{IMAGE}:latest")
        if docker("inspect", "--format", "{{.Image}}", app) != latest_id:
            raise AssertionError("the app container does not run the newest latest build after the update command")
        opener_after, _ = opener_for()
        status, body = request(
            opener_after, "POST", f"https://{lan_address}:{p_mgmt}/api/login",
            {"username": "admin", "password": password},
        )
        if status != 200:
            raise AssertionError(f"sign-in after the update command answered {status}: {body}")
        log("the update command kept the keys, settings and data")

        log("second run on the same installation changes nothing")
        before = snapshot(directory)
        started = docker("inspect", "--format", "{{.State.StartedAt}}", app)
        second = install(
            "--dir", str(directory),
            "--http-port", str(p_http),
            "--https-port", str(p_https),
            "--management-port", str(p_mgmt),
            env=env_one,
            timeout=180,
        )
        if second.returncode != 0:
            raise AssertionError(f"second run failed:\nstdout:\n{second.stdout}\nstderr:\n{second.stderr}")
        for expected in (
            "already installed",
            "Nothing was changed",
            "To update Aegis to the newest build of this tag:",
            "docker compose up -d --pull always --no-deps --wait app",
        ):
            if expected not in second.stdout:
                raise AssertionError(f"second run output is missing {expected!r}:\n{second.stdout}")
        if snapshot(directory) != before:
            raise AssertionError("the second run changed files in the installation folder")
        if container_id(directory) != app:
            raise AssertionError("the second run replaced the app container")
        if docker("inspect", "--format", "{{.State.StartedAt}}", app) != started:
            raise AssertionError("the second run restarted the app container")
        log("second run left files and containers unchanged")

        log("second installation on a computer with only a public address")
        fake_bin = base / "public-only-bin"
        fake_bin.mkdir()
        fake_ip = fake_bin / "ip"
        fake_ip.write_text(
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"-4\" ] && [ \"${2:-}\" = \"addr\" ]; then\n"
            "  printf '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\\n'\n"
            "  printf '    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\\n'\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake_ip.chmod(0o755)
        public_env = os.environ.copy()
        public_env["PATH"] = f"{fake_bin}{os.pathsep}{public_env.get('PATH', '')}"
        directory2 = base / "install-two"
        installs.append(directory2)
        network_two = test_networks.ComposeNetwork(directory2.name, base,
                                                   filename="network-install-two.json")
        env_two = test_networks.compose_environment(public_env, network_two.path,
                                                    "compose.yaml", "compose.management-tls.yaml")
        second_install = install(
            "--dir", str(directory2),
            "--http-port", str(p2_http),
            "--https-port", str(p2_https),
            "--management-port", str(p2_mgmt),
            env=env_two,
            timeout=900,
        )
        if second_install.returncode != 0:
            raise AssertionError(
                f"second installation failed:\nstdout:\n{second_install.stdout}\nstderr:\n{second_install.stderr}"
            )
        for expected in (
            f"Dashboard:  https://localhost:{p2_mgmt}/",
            "public address 203.0.113.10",
            "published on localhost only",
            f"ssh -L {p2_mgmt}:127.0.0.1:{p2_mgmt}",
        ):
            if expected not in second_install.stdout:
                raise AssertionError(f"public-address install output is missing {expected!r}:\n{second_install.stdout}")
        env2 = read_env(directory2)
        if env2.get("MANAGEMENT_PUBLISH") != f"127.0.0.1:{p2_mgmt}":
            raise AssertionError(f"dashboard was published on {env2.get('MANAGEMENT_PUBLISH')} with a public-only address")
        values2 = check_bundle(directory2)
        for name in values:
            if values[name] == values2[name]:
                raise AssertionError(f"the second installation reused {name}")
        app2 = container_id(directory2)
        if container_health(app2) != "healthy":
            raise AssertionError("the second installation is not healthy")
        bind_ip2, bind_port2 = published_management_binding(app2)
        if bind_ip2 != "127.0.0.1" or bind_port2 != str(p2_mgmt):
            raise AssertionError(f"management was published on {bind_ip2}:{bind_port2} with a public-only address")
        opener2, _ = opener_for()
        status, body = request(opener2, "GET", f"https://127.0.0.1:{p2_mgmt}/livez")
        if status != 200:
            raise AssertionError(f"the localhost-only dashboard answered {status} on livez: {body}")
        log("public-only computer kept the dashboard on localhost and generated different keys")

        log("busy port is reported with a clear message and nothing is created")
        directory3 = base / "install-three"
        installs.append(directory3)
        busy = install(
            "--dir", str(directory3),
            "--http-port", str(p3_http),
            "--https-port", str(p3_https),
            "--management-port", str(p_mgmt),
            timeout=120,
        )
        if busy.returncode == 0:
            raise AssertionError("install succeeded while the management port was in use")
        combined = busy.stdout + busy.stderr
        if f"Port {p_mgmt} is already in use" not in combined:
            raise AssertionError(f"the busy port is not reported:\n{combined}")
        if "Aegis needs ports 80 and 443" not in busy.stdout:
            raise AssertionError("the note about ports 80 and 443 is missing")
        if "no terminal to ask for other ports" not in busy.stderr:
            raise AssertionError("the no-terminal busy-port message is missing")
        if directory3.exists():
            raise AssertionError("the busy-port attempt created the installation folder")
        log("busy port stopped the install without changes")

        log("existing database volume without keys stops and explains why")
        orphan_dir = base / "orphan-volume"
        installs.append(orphan_dir)
        orphan_volume = "orphan-volume_postgres"
        checked(["docker", "volume", "create", orphan_volume])
        orphan = install(
            "--dir", str(orphan_dir),
            "--http-port", str(p3_http),
            "--https-port", str(p3_https),
            "--management-port", str(free_ports(1)[0]),
            timeout=120,
        )
        orphan_output = orphan.stdout + orphan.stderr
        if orphan.returncode == 0:
            raise AssertionError("install succeeded on a volume with missing keys")
        if orphan_volume not in orphan_output or "keys for it are missing" not in orphan_output:
            raise AssertionError(f"the missing-keys explanation is incomplete:\n{orphan_output}")
        if f"docker volume rm {orphan_volume}" not in orphan_output:
            raise AssertionError("the missing-keys message does not name how to remove the volume")
        if orphan_dir.exists():
            raise AssertionError("the missing-keys attempt created the installation folder")
        docker("volume", "inspect", orphan_volume)
        log("existing volume without keys stopped the install and stayed untouched")
    finally:
        unregister()
        cleanup()

    log("all end-to-end install checks passed")


if __name__ == "__main__":
    main()
