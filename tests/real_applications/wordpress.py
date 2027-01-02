"""WordPress: the official image with MariaDB, configured for a local origin."""
from __future__ import annotations

import real_applications_lib as lib

DEPENDENCIES = ["real_applications_lib"]

NAME = "wordpress"
TITLE = "WordPress"
HOST = "wordpress.example.com"
SCENARIO = "wordpress.cjs"
UPSTREAM = "http://target:80"
READY_PATH = "/wp-login.php"
IMAGES = ["wordpress:7.2.0-php8.4-apache", "mariadb:11.4"]
MEMORY_MB = 2560


def volumes() -> dict[str, dict[str, str]]:
    """Return the named volumes this application keeps its data in."""
    return {"target_data": {}, "target_db": {}}


def _config_extra(base_url: str) -> str:
    """Return the wp-config extra PHP that pins the site origin and stops outbound calls."""
    lines = [
        f"define('WP_HOME', '{base_url}');",
        f"define('WP_SITEURL', '{base_url}');",
        "define('WP_HTTP_BLOCK_EXTERNAL', true);",
        "define('AUTOMATIC_UPDATER_DISABLED', true);",
        "define('WP_AUTO_UPDATE_CORE', false);",
        "define('DISABLE_WP_CRON', true);",
        "define('FS_METHOD', 'direct');",
    ]
    return " ".join(lines)


def services(settings: lib.AppSettings) -> dict[str, dict[str, object]]:
    """Return the compose services for WordPress and its database."""
    password = settings.value("db_password")
    target: dict[str, object] = {
        "image": IMAGES[0], "pull_policy": "never", "mem_limit": "1536m",
        "environment": {
            "WORDPRESS_DB_HOST": "target-db:3306",
            "WORDPRESS_DB_NAME": "wordpress",
            "WORDPRESS_DB_USER": "wordpress",
            "WORDPRESS_DB_PASSWORD": password,
            "WORDPRESS_CONFIG_EXTRA": _config_extra(settings.base_url),
        },
        "depends_on": {"target-db": {"condition": "service_healthy"}},
    }
    database = {
        "image": IMAGES[1], "pull_policy": "never", "mem_limit": "1024m",
        "environment": {"MARIADB_DATABASE": "wordpress", "MARIADB_USER": "wordpress",
                        "MARIADB_PASSWORD": password, "MARIADB_RANDOM_ROOT_PASSWORD": "1"},
        "volumes": ["target_db:/var/lib/mysql"],
        "healthcheck": {"test": ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"],
                        "interval": "3s", "timeout": "5s", "retries": 40},
    }
    target["volumes"] = ["target_data:/var/www/html"]
    return {"target": target, "target-db": database}
