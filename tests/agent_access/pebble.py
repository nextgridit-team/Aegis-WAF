"""Local Pebble ACME fixture for the certificate workflow scenario (#1391).

Extends the isolated drill stack with one Pebble container and a private test
authority copied from `tests/acme-browser.py`: Pebble issues certificates over
HTTP-01, resolving the application hostname inside the throwaway network.
Fixtures stay inside the stack; no public CA or DNS is contacted.
"""

import json
import socket
import ssl
import time
import urllib.request
from pathlib import Path

import test_networks
from . import lib

DEPENDENCIES = ["test_networks"]
ACME_DIRECTORY = "https://pebble:14000/dir"
PEBBLE_CONFIG = {
    "pebble": {
        "listenAddress": "0.0.0.0:14000",
        "managementListenAddress": "0.0.0.0:15000",
        "certificate": "/test/pebble.pem",
        "privateKey": "/test/pebble.key",
        "httpPort": 8080,
        "tlsPort": 8443,
        "retryAfter": {"authz": 1, "order": 1},
        "profiles": {"default": {"description": "Isolated test certificates",
            "validityPeriod": 7776000}},
    }
}


class Stack(lib.Stack):
    """A drill stack that also trusts and runs a local Pebble ACME authority."""

    @classmethod
    def _material(cls, state_dir, harness):
        secret_dir, chain, key = super()._material(state_dir, harness)
        state_dir = Path(state_dir)
        ca, ca_key = state_dir / "pebble.pem", state_dir / "pebble.key"
        harness.run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(ca_key), "-out", str(ca),
            "-days", "2", "-subj", "/CN=Aegis isolated ACME test",
            "-addext", "subjectAltName=DNS:pebble",
            "-addext", "basicConstraints=critical,CA:TRUE")
        ca.chmod(0o444)
        ca_key.chmod(0o444)
        config = state_dir / "pebble.json"
        config.write_text(json.dumps(PEBBLE_CONFIG))
        config.chmod(0o444)
        return secret_dir, chain, key

    @classmethod
    def _overlay_document(cls, image, subnet, secret_dir, harness):
        doc = super()._overlay_document(image, subnet, secret_dir, harness)
        state_dir = Path(secret_dir).parent
        trust_mount = f"{state_dir / 'pebble.pem'}:/test-trust/pebble.pem:ro"
        app = doc["services"]["app"]
        app["environment"] = dict(app.get("environment") or {}, SSL_CERT_FILE="/test-trust/pebble.pem")
        app["volumes"] = [trust_mount]
        app["networks"] = {"default": {"aliases": [certificate_host()]}}
        management = doc["services"]["app_mgmt"]
        management["environment"] = dict(management.get("environment") or {},
            SSL_CERT_FILE="/test-trust/pebble.pem")
        management["volumes"] = [trust_mount]
        doc["services"]["pebble"] = {
            "image": "ghcr.io/letsencrypt/pebble:latest",
            "pull_policy": "if_not_present",
            "command": ["-config", "/test/pebble.json", "-strict=false"],
            "environment": {"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"},
            "ports": ["127.0.0.1:0:15000"],
            "volumes": [f"{state_dir / 'pebble.json'}:/test/pebble.json:ro",
                f"{state_dir / 'pebble.pem'}:/test/pebble.pem:ro",
                f"{state_dir / 'pebble.key'}:/test/pebble.key:ro"],
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
        }
        return doc


def certificate_host():
    """The application hostname Pebble validates the HTTP-01 challenge for."""
    return "secure.example.com"


def compose_command(state):
    """The compose invocation with the stack's own overlay file."""
    command = ["docker", "compose", "-p", state["project"]]
    command += test_networks.compose_file(lib.drill.ROOT / "compose.yaml")
    command += test_networks.compose_file(Path(state["state_dir"]) / "compose.json")
    override = state.get("network_override") or ""
    if override and Path(override).is_file():
        command += test_networks.compose_file(override)
    return command


def hostname_mcp_url(state):
    """The management MCP URL by the stack's certificate hostname (with SNI)."""
    return state["mcp_url"].replace("127.0.0.1", state["hostname"])


class HostNameResolution:
    """Resolve one stack hostname to loopback for the harness process only.

    The documented management endpoint uses the certificate hostname; mapping
    its name to the published loopback port lets the harness send TLS SNI
    exactly as a client visiting that hostname does.
    """

    def __init__(self, hostname, address="127.0.0.1"):
        self.hostname = hostname
        self.address = address
        self.original = None

    def __enter__(self):
        self.original = socket.getaddrinfo
        original = self.original

        def resolve(host, port, *args, **kwargs):
            if host == self.hostname:
                host = self.address
            return original(host, port, *args, **kwargs)

        socket.getaddrinfo = resolve
        return self

    def __exit__(self, *_exc):
        if self.original is not None:
            socket.getaddrinfo = self.original
        return False


def start(ctx):
    """Start Pebble on the booted stack and return its directory and trust root."""
    state = ctx.state
    compose = compose_command(state)
    lib.drill.host_command(*compose, "up", "-d", "--no-build", "--no-recreate",
        "--wait", "--wait-timeout", "120", "pebble")
    port_text = lib.drill.host_command(*compose, "port", "pebble", "15000").stdout.strip()
    if not port_text.startswith("127.0.0.1:"):
        raise lib.DrillError(f"Pebble management port is not bound to localhost: {port_text}")
    port = int(port_text.rsplit(":", 1)[1])
    context = ssl.create_default_context(cafile=str(Path(state["state_dir"]) / "pebble.pem"))
    context.check_hostname = False
    endpoint = f"https://127.0.0.1:{port}/roots/0"
    deadline = time.monotonic() + 60
    root = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(endpoint, timeout=5, context=context) as response:
                text = response.read().decode()
            if text.startswith("-----BEGIN CERTIFICATE-----"):
                root = text
                break
        except (OSError, ValueError):
            pass
        time.sleep(1)
    if root is None:
        raise lib.DrillError("Pebble did not expose its issuing root")
    root_file = Path(state["state_dir"]) / "issuer.pem"
    root_file.write_text(root)
    ctx.fixture("harness started the local Pebble ACME test authority in the stack network")
    return {"directory": ACME_DIRECTORY, "root": str(root_file),
        "management_port": port}
