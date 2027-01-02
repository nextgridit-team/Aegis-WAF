#!/usr/bin/env python3
"""Docker topology, certificates and cleanup for the Authentik login harness.

This module holds the pieces of tests/authentik-login.py that can be checked
without Docker: the pinned Authentik image version, the generated Compose
document, the TLS fixture and the project cleanup. Everything uses synthetic
credentials, reserved example.com hostnames and a private internal network.
"""
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from typing import Any

import test_networks

DEPENDENCIES = []

AUTHENTIK_VERSION = "2026.11.1"
AUTHENTIK_SERVER_IMAGE = f"ghcr.io/goauthentik/server:{AUTHENTIK_VERSION}"
AUTHENTIK_PROXY_IMAGE = f"ghcr.io/goauthentik/proxy:{AUTHENTIK_VERSION}"
POSTGRES_IMAGE = "postgres:18-alpine"
REDIS_IMAGE = "redis:8-alpine"
NGINX_IMAGE = "nginx:stable-alpine"
HAPROXY_IMAGE = "haproxy:3.2-alpine"
APP_IMAGE = "python:3.13-alpine"
AUTH_HOST = "auth.example.com"
APP_HOST = "app.example.com"
APP2_HOST = "app2.example.com"
BASE_SERVICES = ("db", "aegis", "authentik-db", "authentik-redis", "authentik-server",
                 "authentik-worker", "auth-nginx", "app-tls", "app1", "app2")


def run_command(arguments: list[str], timeout: int = 120,
                env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run one command with a timeout and raise with its output when it fails."""
    completed = try_command(arguments, timeout=timeout, env=env)
    if completed.returncode:
        tail = " | ".join((completed.stderr or completed.stdout).strip().splitlines()[-3:])
        raise RuntimeError(f"command failed ({completed.returncode}): {' '.join(arguments[:3])}: {tail}")
    return completed


def try_command(arguments: list[str], timeout: int = 120,
                env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run one command with a timeout and return its result without raising."""
    return subprocess.run(arguments, capture_output=True, text=True,
                          timeout=timeout, env=env, check=False)


def write_file(path: Path, content: str, mode: int = 0o644) -> None:
    """Write a small fixture file with an explicit mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)


def generate_secrets() -> dict[str, str]:
    """Create every synthetic account password, token and client secret."""
    database_password = secrets.token_hex(24)
    return {
        "postgres_password": database_password,
        "database_url": f"postgres://aegis_waf:{database_password}@db:5432/aegis_waf?sslmode=disable",
        "encryption_key": base64.b64encode(secrets.token_bytes(32)).decode(),
        "bootstrap_secret": secrets.token_urlsafe(48),
        "authentik_db_password": secrets.token_hex(24),
        "authentik_secret_key": secrets.token_urlsafe(60),
        "authentik_bootstrap_token": secrets.token_urlsafe(36),
        "authentik_bootstrap_password": secrets.token_urlsafe(32),
        "aegis_admin_user": "authentik-test-admin",
        "aegis_admin_password": secrets.token_urlsafe(32),
        "alice_password": secrets.token_urlsafe(24),
        "bob_password": secrets.token_urlsafe(24),
        "app1_secret": secrets.token_urlsafe(24),
        "app2_secret": secrets.token_urlsafe(24),
        "app1_client_secret": secrets.token_urlsafe(24),
    }


def generate_certificates(directory: Path) -> dict[str, Path]:
    """Create a synthetic CA and TLS certificates for auth and both app hosts."""
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o755)
    ca_key, ca_crt = directory / "ca.key", directory / "ca.crt"
    run_command(["openssl", "req", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "30",
                 "-subj", "/CN=Aegis Authentik test CA",
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash",
                 "-addext", "authorityKeyIdentifier=keyid:always"], timeout=60)
    names = (("auth", f"DNS:{AUTH_HOST}"), ("app", f"DNS:{APP_HOST},DNS:{APP2_HOST}"))
    for name, subject_alt_name in names:
        sign_certificate(directory, name, subject_alt_name)
    for path in directory.iterdir():
        path.chmod(0o644)
    return {"ca": ca_crt, "auth_crt": directory / "auth.crt", "auth_key": directory / "auth.key",
            "app_crt": directory / "app.crt", "app_key": directory / "app.key"}


def sign_certificate(directory: Path, name: str, subject_alt_name: str) -> None:
    """Sign one server certificate with the generated test CA."""
    key, csr, crt = directory / f"{name}.key", directory / f"{name}.csr", directory / f"{name}.crt"
    extensions = directory / f"{name}.ext"
    run_command(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-nodes", "-keyout", str(key), "-out", str(csr),
                 "-subj", "/CN=" + subject_alt_name.split(":", 1)[1]], timeout=60)
    write_file(extensions,
               f"subjectAltName={subject_alt_name}\nbasicConstraints=critical,CA:FALSE\n"
               "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
               "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    run_command(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.crt"),
                 "-CAkey", str(directory / "ca.key"), "-CAcreateserial", "-out", str(crt),
                 "-days", "30", "-extfile", str(extensions)], timeout=60)


def nginx_config() -> str:
    """Return the TLS reverse proxy configuration in front of Authentik."""
    return (
        "events {}\n"
        "http {\n"
        "  map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"
        "  access_log off;\n"
        "  client_body_temp_path /tmp/client_temp;\n"
        "  proxy_temp_path /tmp/proxy_temp;\n"
        "  fastcgi_temp_path /tmp/fastcgi_temp;\n"
        "  uwsgi_temp_path /tmp/uwsgi_temp;\n"
        "  scgi_temp_path /tmp/scgi_temp;\n"
        "  server {\n"
        "    listen 443 ssl;\n"
        f"    server_name {AUTH_HOST};\n"
        "    ssl_certificate /etc/nginx/certs/auth.crt;\n"
        "    ssl_certificate_key /etc/nginx/certs/auth.key;\n"
        "    client_max_body_size 10m;\n"
        "    location / {\n"
        "      proxy_pass http://authentik-server:9000;\n"
        "      proxy_http_version 1.1;\n"
        "      proxy_set_header Host $host;\n"
        "      proxy_set_header X-Forwarded-Proto https;\n"
        "      proxy_set_header X-Forwarded-Host $host;\n"
        "      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "      proxy_set_header Upgrade $http_upgrade;\n"
        "      proxy_set_header Connection $connection_upgrade;\n"
        "    }\n"
        "  }\n"
        "}\n")


def haproxy_config() -> str:
    """Return the TCP pass-through that delivers TLS unchanged to Aegis."""
    return ("global\n  maxconn 4096\n"
            "defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 60s\n"
            "  timeout server 60s\n"
            "frontend ingress\n  bind :443\n  default_backend aegis\n"
            "backend aegis\n  server aegis aegis:8443\n")


def authentik_environment(values: dict[str, str]) -> dict[str, str]:
    """Return the shared environment of the Authentik server and worker."""
    return {
        "AUTHENTIK_SECRET_KEY": values["authentik_secret_key"],
        "AUTHENTIK_POSTGRESQL__HOST": "authentik-db",
        "AUTHENTIK_POSTGRESQL__USER": "authentik",
        "AUTHENTIK_POSTGRESQL__NAME": "authentik",
        "AUTHENTIK_POSTGRESQL__PASSWORD": values["authentik_db_password"],
        "AUTHENTIK_REDIS__HOST": "authentik-redis",
        "AUTHENTIK_BOOTSTRAP_TOKEN": values["authentik_bootstrap_token"],
        "AUTHENTIK_BOOTSTRAP_PASSWORD": values["authentik_bootstrap_password"],
        "AUTHENTIK_BOOTSTRAP_EMAIL": "admin@example.com",
        "AUTHENTIK_ERROR_REPORTING__ENABLED": "false",
        "AUTHENTIK_WEB__BASE_URL": "https://" + AUTH_HOST,
        "AUTHENTIK_WEB__TRUSTED_PROXIES": "*",
    }


def aegis_environment(image: str, values: dict[str, str]) -> dict[str, object]:
    """Return the Aegis container definition."""
    return {
        "image": image, "pull_policy": "never",
        "environment": {
            "DATABASE_URL": values["database_url"],
            "ENCRYPTION_KEY": values["encryption_key"],
            "ENCRYPTION_KEY_ID": "primary",
            "BOOTSTRAP_SECRET": values["bootstrap_secret"],
            "HTTP_ADDR": ":8080", "HTTPS_ADDR": ":8443",
            "MANAGEMENT_ADDR": ":9090", "TMPDIR": "/tmp",
        },
        "read_only": True,
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=32m,mode=1777"],
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "depends_on": {"db": {"condition": "service_healthy"}},
    }


def fixture_app_environment(values: dict[str, str], paths: dict[str, Path]) -> dict[str, object]:
    """Return the OIDC fixture application container definition."""
    return {
        "image": APP_IMAGE, "command": ["python3", "/app/app.py"],
        "environment": {
            "APP_ROLE": "oidc",
            "APP_ISSUER": f"https://{AUTH_HOST}/application/o/app1-portal/",
            "APP_CLIENT_ID": "app1-internal",
            "APP_CLIENT_SECRET": values["app1_client_secret"],
            "APP_REDIRECT_URI": f"https://{APP_HOST}/app/callback",
            "CA_FILE": "/certs/ca.crt",
        },
        "volumes": [f"{paths['app_script']}:/app/app.py:ro", f"{paths['cert_dir']}:/certs:ro"],
        "networks": {"default": {"aliases": ["app1"]}},
    }


def driver_environment(values: dict[str, str], paths: dict[str, Path]) -> dict[str, object]:
    """Return the driver container definition."""
    return {
        "image": APP_IMAGE,
        "command": ["python3", "/driver/driver.py", "${DRIVER_PHASE:-provision}"],
        "environment": {
            "CA_FILE": "/certs/ca.crt",
            "AUTHENTIK_TOKEN": values["authentik_bootstrap_token"],
            "ALICE_PASSWORD": values["alice_password"],
            "BOB_PASSWORD": values["bob_password"],
            "AEGIS_ADMIN_USER": values["aegis_admin_user"],
            "AEGIS_ADMIN_PASSWORD": values["aegis_admin_password"],
            "AEGIS_BOOTSTRAP_SECRET": values["bootstrap_secret"],
            "AEGIS_APP1_SECRET": values["app1_secret"],
            "AEGIS_APP2_SECRET": values["app2_secret"],
            "APP1_CLIENT_SECRET": values["app1_client_secret"],
        },
        "volumes": [f"{paths['driver_script']}:/driver/driver.py:ro",
                    f"{paths['cert_dir']}:/certs:ro", f"{paths['out_dir']}:/out"],
    }


def compose_document(image: str, values: dict[str, str], paths: dict[str, Path]) -> dict[str, object]:
    """Build the isolated Compose project used by the harness."""
    ak_env = authentik_environment(values)
    db_health = {"test": ["CMD-SHELL", "pg_isready -U aegis_waf -d aegis_waf"],
                 "interval": "2s", "timeout": "2s", "retries": 40}
    ak_db_health = {"test": ["CMD-SHELL", "pg_isready -U authentik -d authentik"],
                    "interval": "2s", "timeout": "2s", "retries": 40}
    redis_health = {"test": ["CMD", "redis-cli", "ping"], "interval": "2s",
                    "timeout": "2s", "retries": 40}
    services: dict[str, Any] = {
        "db": {"image": POSTGRES_IMAGE,
               "environment": {"POSTGRES_DB": "aegis_waf", "POSTGRES_USER": "aegis_waf",
                               "POSTGRES_PASSWORD": values["postgres_password"]},
               "healthcheck": db_health, "volumes": ["aegis_data:/var/lib/postgresql"]},
        "aegis": aegis_environment(image, values),
        "authentik-db": {"image": POSTGRES_IMAGE,
                         "environment": {"POSTGRES_DB": "authentik", "POSTGRES_USER": "authentik",
                                         "POSTGRES_PASSWORD": values["authentik_db_password"]},
                         "healthcheck": ak_db_health,
                         "volumes": ["authentik_data:/var/lib/postgresql"]},
        "authentik-redis": {"image": REDIS_IMAGE, "healthcheck": redis_health},
        "authentik-server": {
            "image": AUTHENTIK_SERVER_IMAGE, "command": "server", "environment": ak_env,
            "depends_on": {"authentik-db": {"condition": "service_healthy"},
                           "authentik-redis": {"condition": "service_healthy"}}},
        "authentik-worker": {
            "image": AUTHENTIK_SERVER_IMAGE, "command": "worker", "environment": ak_env,
            "depends_on": {"authentik-db": {"condition": "service_healthy"},
                           "authentik-redis": {"condition": "service_healthy"}}},
        "auth-nginx": {"image": NGINX_IMAGE,
                       "networks": {"default": {"aliases": [AUTH_HOST]}},
                       "volumes": [f"{paths['nginx_conf']}:/etc/nginx/nginx.conf:ro",
                                   f"{paths['cert_dir']}:/etc/nginx/certs:ro"],
                       "depends_on": ["authentik-server"]},
        "app-tls": {"image": HAPROXY_IMAGE,
                    "command": ["haproxy", "-W", "-db", "-f", "/usr/local/etc/haproxy/haproxy.cfg"],
                    "networks": {"default": {"aliases": [APP_HOST, APP2_HOST]}},
                    "volumes": [f"{paths['haproxy_conf']}:/usr/local/etc/haproxy/haproxy.cfg:ro"],
                    "read_only": True, "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"], "depends_on": ["aegis"]},
        "app1": fixture_app_environment(values, paths),
        "app2": {"image": APP_IMAGE, "command": ["python3", "/app/app.py"],
                 "environment": {"APP_ROLE": "proxy"},
                 "volumes": [f"{paths['app_script']}:/app/app.py:ro"],
                 "networks": {"default": {"aliases": ["app2"]}}},
        "outpost": {"image": AUTHENTIK_PROXY_IMAGE,
                    "environment": {"AUTHENTIK_HOST": "http://authentik-server:9000",
                                    "AUTHENTIK_HOST_BROWSER": "https://" + AUTH_HOST,
                                    "AUTHENTIK_INSECURE": "false",
                                    "AUTHENTIK_TOKEN": "${OUTPOST_TOKEN:-unset}"},
                    "networks": {"default": {"aliases": ["outpost"]}},
                    "depends_on": ["authentik-server"]},
        "driver": driver_environment(values, paths),
    }
    return {
        "services": services,
        "networks": {"default": {"internal": True}},
        "volumes": {"aegis_data": {}, "authentik_data": {}},
    }


def prepare_runtime(temp: Path, image: str, project: str = "aegis-authentik") -> tuple[str, Path]:
    """Write certificates, proxy configs and the Compose override for one run."""
    values = generate_secrets()
    cert_dir, out_dir = temp / "certs", temp / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o777)
    generate_certificates(cert_dir)
    repo_tests = Path(__file__).resolve().parent
    paths: dict[str, Path] = {
        "cert_dir": cert_dir, "out_dir": out_dir,
        "driver_script": repo_tests / "authentik_login_driver.py",
        "app_script": repo_tests / "authentik_login_app.py",
        "nginx_conf": temp / "nginx.conf", "haproxy_conf": temp / "haproxy.cfg",
        "override": temp / "compose.json",
    }
    write_file(paths["nginx_conf"], nginx_config())
    write_file(paths["haproxy_conf"], haproxy_config())
    write_file(paths["override"], json.dumps(compose_document(image, values, paths), indent=2),
               mode=0o600)
    test_networks.ComposeNetwork(project, temp, filename="network.json")
    return str(paths["override"]), out_dir


def compose_command(project: str, override: str, *arguments: str) -> list[str]:
    """Return the docker compose command line for one project and override."""
    command = ["docker", "compose", "-p", project]
    command += test_networks.compose_file(override)
    network = Path(override).with_name("network.json")
    if network.is_file():
        command += test_networks.compose_file(network)
    command += list(arguments)
    return command


def compose_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return the host environment with optional phase or token additions."""
    environment = dict(os.environ)
    if extra:
        environment.update(extra)
    return environment


def start_stack(project: str, override: str) -> None:
    """Start the base services and wait for their health checks."""
    command = compose_command(project, override, "up", "-d", "--wait",
                              "--wait-timeout", "300", *BASE_SERVICES)
    network = Path(override).with_name("network.json")
    test_networks.retry_on_overlap(
        lambda: run_command(command, timeout=330),
        lambda: test_networks.rewrite_network_file(network),
    )


def run_driver(project: str, override: str, phase: str,
               extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run one driver phase in a throwaway container on the project network."""
    environment = compose_env({"DRIVER_PHASE": phase, **(extra or {})})
    completed = try_command(compose_command(project, override, "run", "--rm", "-T", "driver"),
                            timeout=420, env=environment)
    if completed.stdout:
        print(completed.stdout, end="", flush=True)
    if completed.returncode:
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, flush=True)
        tail = " | ".join(completed.stderr.strip().splitlines()[-3:])
        raise RuntimeError(f"driver phase {phase} failed ({completed.returncode}): {tail}")
    return completed


def start_outpost(project: str, override: str, token: str) -> None:
    """Start the fixed-version Authentik proxy outpost with its generated token."""
    environment = compose_env({"OUTPOST_TOKEN": token})
    command = compose_command(project, override, "up", "-d", "--wait",
                              "--wait-timeout", "180", "outpost")
    network = Path(override).with_name("network.json")
    test_networks.retry_on_overlap(
        lambda: run_command(command, timeout=200, env=environment),
        lambda: test_networks.rewrite_network_file(network),
    )


def read_outpost_token(out_dir: Path) -> str:
    """Read the outpost API token written by the provisioning phase."""
    token = (out_dir / "outpost_token.txt").read_text(encoding="utf-8").strip()
    if not token:
        raise RuntimeError("provisioning did not write the outpost token")
    return token


def cleanup_project(project: str, override: str, temp: Path) -> None:
    """Remove every container, network and volume this run created."""
    label = f"label=com.docker.compose.project={project}"
    try:
        if override and Path(override).exists():
            try_command(compose_command(project, override, "down", "-v", "--remove-orphans"),
                        timeout=120)
        containers = try_command(["docker", "ps", "-aq", "--filter", label],
                                 timeout=60).stdout.split()
        if containers:
            try_command(["docker", "rm", "-f", *containers], timeout=120)
        for kind in ("network", "volume"):
            items = try_command(["docker", kind, "ls", "-q", "--filter", label],
                                timeout=60).stdout.split()
            if items:
                try_command(["docker", kind, "rm", *items], timeout=120)
        test_networks.cleanup_project(project)
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def check_image_present(image: str) -> None:
    """Raise a clear error when the Aegis image is missing and --no-build is used."""
    result = try_command(["docker", "image", "inspect", image], timeout=60)
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        tail = " | ".join(lines[-2:])
        detail = f": {tail}" if tail else ""
        raise RuntimeError(f"image {image} is not present; build it or omit --no-build{detail}")


def build_image(image: str, root: Path) -> None:
    """Build the Aegis image from the repository checkout."""
    run_command(["docker", "build", "-t", image, str(root)], timeout=1800)
