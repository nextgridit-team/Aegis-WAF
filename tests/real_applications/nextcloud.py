"""Nextcloud: the official Apache image with MariaDB and a generated administrator."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "nextcloud"
TITLE = "Nextcloud"
HOST = "nextcloud.example.com"
SCENARIO = "nextcloud.cjs"
UPSTREAM = "http://target:80"
READY_PATH = "/status.php"
IMAGES = ["nextcloud:35.0.4-apache", "mariadb:11.4"]
MEMORY_MB = 2560


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}, "target_db": {}}


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose services for Nextcloud and its database."""
    password = settings.value("db_password")
    host_port = f"{settings.host}:{settings.port}"
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "1536m",
        "environment": {
            "MYSQL_HOST": "target-db",
            "MYSQL_DATABASE": "nextcloud",
            "MYSQL_USER": "nextcloud",
            "MYSQL_PASSWORD": password,
            "NEXTCLOUD_ADMIN_USER": settings.value("admin_user"),
            "NEXTCLOUD_ADMIN_PASSWORD": settings.value("admin_password"),
            "NEXTCLOUD_TRUSTED_DOMAINS": f"{settings.host} 127.0.0.1 localhost",
            "OVERWRITEHOST": host_port,
            "OVERWRITEPROTOCOL": settings.base_url.split(":", 1)[0],
            "OVERWRITECLIURL": settings.base_url,
            "NEXTCLOUD_UPDATE": "1",
        },
        "depends_on": ["target-db"],
        "volumes": ["target_data:/var/www/html"],
    }
    database = {
        "image": IMAGES[1], "pull_policy": "never", "mem_limit": "900m",
        "environment": {"MARIADB_DATABASE": "nextcloud", "MARIADB_USER": "nextcloud",
                        "MARIADB_PASSWORD": password, "MARIADB_RANDOM_ROOT_PASSWORD": "1"},
        "volumes": ["target_db:/var/lib/mysql"],
    }
    return {"target": target, "target-db": database}
