"""Grafana: the official open-source image with a generated administrator."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "grafana"
TITLE = "Grafana"
HOST = "grafana.example.com"
SCENARIO = "grafana.cjs"
UPSTREAM = "http://target:3000"
READY_PATH = "/login"
IMAGES = ["grafana/grafana-oss:13.0.2"]
MEMORY_MB = 1024


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose service for Grafana."""
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "900m",
        "environment": {
            "GF_SECURITY_ADMIN_USER": settings.value("admin_user"),
            "GF_SECURITY_ADMIN_PASSWORD": settings.value("admin_password"),
            "GF_SERVER_ROOT_URL": settings.base_url + "/",
            "GF_SERVER_DOMAIN": settings.host,
            "GF_ANALYTICS_REPORTING_ENABLED": "false",
            "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
            "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
            "GF_USERS_DEFAULT_LANGUAGE": "en-US",
            "GF_PLUGINS_PREINSTALL_DISABLED": "true",
        },
        "volumes": ["target_data:/var/lib/grafana"],
    }
    return {"target": target}
