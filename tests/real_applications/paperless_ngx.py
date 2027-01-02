"""Paperless-ngx: the official image with Redis and its single-container SQLite store."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "paperless-ngx"
TITLE = "Paperless-ngx"
HOST = "paperless.example.com"
SCENARIO = "paperless_ngx.cjs"
UPSTREAM = "http://target:8000"
READY_PATH = "/accounts/login/"
IMAGES = ["ghcr.io/paperless-ngx/paperless-ngx:2.20.5", "redis:7-alpine"]
MEMORY_MB = 1536


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}, "target_media": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose services for Paperless-ngx and Redis."""
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "1024m",
        "environment": {
            "PAPERLESS_REDIS": "redis://target-redis:6379",
            "PAPERLESS_SECRET_KEY": settings.value("secret_key"),
            "PAPERLESS_URL": settings.base_url,
            "PAPERLESS_ADMIN_USER": settings.value("admin_user"),
            "PAPERLESS_ADMIN_PASSWORD": settings.value("admin_password"),
            "PAPERLESS_ADMIN_MAIL": settings.value("admin_email"),
            "PAPERLESS_TIME_ZONE": "UTC",
            "PAPERLESS_OCR_MODE": "skip",
            "PAPERLESS_TIKA_ENABLED": "0",
        },
        "depends_on": ["target-redis"],
        "volumes": ["target_data:/usr/src/paperless/data", "target_media:/usr/src/paperless/media"],
    }
    redis = {"image": IMAGES[1], "pull_policy": "never", "mem_limit": "256m"}
    return {"target": target, "target-redis": redis}
