"""Jellyfin: the official media server image with its first-run setup wizard."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "jellyfin"
TITLE = "Jellyfin"
HOST = "jellyfin.example.com"
SCENARIO = "jellyfin.cjs"
UPSTREAM = "http://target:8096"
READY_PATH = "/System/Info/Public"
IMAGES = ["jellyfin/jellyfin:10.11.4"]
MEMORY_MB = 1024


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_config": {}, "target_cache": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose service for Jellyfin."""
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "900m",
        "environment": {"JELLYFIN_PublishedServerUrl": settings.base_url},
        "volumes": ["target_config:/config", "target_cache:/cache"],
    }
    return {"target": target}
