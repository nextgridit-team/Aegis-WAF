"""Gitea: the official image with its default SQLite database."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "gitea"
TITLE = "Gitea"
HOST = "gitea.example.com"
SCENARIO = "gitea.cjs"
UPSTREAM = "http://target:3000"
READY_PATH = "/"
IMAGES = ["gitea/gitea:29.0.0"]
MEMORY_MB = 1024


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose service for Gitea."""
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "768m", "restart": "unless-stopped",
        "environment": {
            "USER_UID": "1000", "USER_GID": "1000",
            "GITEA__server__ROOT_URL": settings.base_url + "/",
            "GITEA__server__DOMAIN": settings.host,
            "GITEA__server__SSH_DOMAIN": settings.host,
            "GITEA__server__HTTP_PORT": "3000",
            "GITEA__server__DISABLE_SSH": "true",
            "GITEA__service__DISABLE_REGISTRATION": "true",
        },
        "volumes": ["target_data:/data"],
    }
    return {"target": target}
