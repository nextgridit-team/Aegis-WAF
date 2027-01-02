"""Home Assistant: the official container with its first-run onboarding."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "home-assistant"
TITLE = "Home Assistant"
HOST = "homeassistant.example.com"
SCENARIO = "home_assistant.cjs"
UPSTREAM = "http://target:8123"
READY_PATH = "/manifest.json"
IMAGES = ["ghcr.io/home-assistant/home-assistant:2026.1.0"]
MEMORY_MB = 1024


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose service for Home Assistant with the proxy range trusted."""
    config = settings.uploads.parent / "configuration.yaml"
    config.write_text("http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n"
                      "    - 10.223.0.0/16\n    - 172.16.0.0/12\n    - 127.0.0.1\n", encoding="utf-8")
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "900m",
        "environment": {"TZ": "UTC"},
        "volumes": ["target_data:/config", f"{config}:/config/configuration.yaml:ro"],
    }
    return {"target": target}
