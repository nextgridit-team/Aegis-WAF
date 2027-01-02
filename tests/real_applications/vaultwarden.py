"""Vaultwarden: the official server image with the bundled web vault over HTTPS."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "vaultwarden"
TITLE = "Vaultwarden"
HOST = "vaultwarden.example.com"
SCENARIO = "vaultwarden.cjs"
UPSTREAM = "http://target:80"
READY_PATH = "/alive"
IMAGES = ["vaultwarden/server:1.38.0"]
MEMORY_MB = 512
SECURE_ORIGIN = True
HTTPS = True


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose service for Vaultwarden, with Rocket TLS in the direct run."""
    environment: dict[str, object] = {
        "DOMAIN": settings.base_url,
        "SIGNUPS_ALLOWED": "true",
        "INVITATIONS_ALLOWED": "false",
        "WEB_VAULT_ENABLED": "true",
        "SIGNUPS_VERIFY": "false",
    }
    volumes = ["target_data:/data"]
    if settings.phase == "direct":
        cert, key = settings.value("tls_cert_file"), settings.value("tls_key_file")
        environment["ROCKET_TLS"] = '{certs="/tls/cert.pem",key="/tls/key.pem"}'
        volumes += [f"{cert}:/tls/cert.pem:ro", f"{key}:/tls/key.pem:ro"]
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "512m",
        "environment": environment, "volumes": volumes,
    }
    return {"target": target}
