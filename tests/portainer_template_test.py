#!/usr/bin/env python3
"""Self-test for the Portainer template checker and the committed template.

The real template and stack file must pass, and small mutations must each fail
with the matching reason: invalid JSON or YAML, a wrong field or type, a form
field other than the database password and ports, a default password, a wrong
image tag, a port or setting that differs from compose.yaml, privileged mode,
a user override, a published database port, a host-path volume, a missing
password message and an image without its /config directory.
"""
from pathlib import Path
import tempfile
import unittest

import portainer_template

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / portainer_template.TEMPLATE_PATH
STACK = ROOT / portainer_template.STACK_PATH
BASE = ROOT / portainer_template.BASE_COMPOSE_PATH
DOCKERFILE = ROOT / portainer_template.DOCKERFILE_PATH


class PortainerTemplateTest(unittest.TestCase):
    """Validate the committed files and prove each check rejects a mutation."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aegis-portainer-template-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.original = TEMPLATE.read_text(encoding="utf-8")
        self.stack_original = STACK.read_text(encoding="utf-8")
        self.entry, problems = portainer_template.document_entry(portainer_template.load_template(TEMPLATE))
        self.assertEqual(problems, [], "\n".join(problems))
        assert self.entry is not None

    def mutate_template(self, old: str, new: str) -> list[str]:
        """Write a template copy with one replacement and return its problems."""
        self.assertIn(old, self.original, f"mutation anchor not found: {old!r}")
        path = self.tmp / "portainer-template.json"
        path.write_text(self.original.replace(old, new, 1), encoding="utf-8")
        return portainer_template.validate_template(path, ROOT)

    def mutate_stack(self, old: str, new: str) -> list[str]:
        """Write a stack copy with one replacement and validate it."""
        self.assertIn(old, self.stack_original, f"mutation anchor not found: {old!r}")
        path = self.tmp / "compose.yaml"
        path.write_text(self.stack_original.replace(old, new, 1), encoding="utf-8")
        return portainer_template.validate_stack(self.entry, path, BASE)

    def test_committed_template_is_valid(self) -> None:
        problems = portainer_template.validate_template(TEMPLATE, ROOT)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_reads_template_fields_for_the_runtime_test(self) -> None:
        self.assertEqual(self.entry["type"], 3)
        self.assertEqual(self.entry["title"], "Aegis WAF")
        self.assertEqual(self.entry["name"], "aegis-waf")
        repository = self.entry["repository"]
        self.assertEqual(repository["stackfile"], portainer_template.STACK_PATH.as_posix())
        repository_url = repository["url"]
        self.assertEqual(repository_url, portainer_template.REPOSITORY_URL)
        env = {item["name"]: item for item in self.entry["env"]}
        self.assertEqual(set(env), portainer_template.EXPECTED_ENV_NAMES)
        self.assertNotIn("default", env["DATABASE_PASSWORD"])
        self.assertEqual(env["AEGIS_HTTP_PORT"]["default"], "80")
        self.assertEqual(env["AEGIS_MANAGEMENT_PORT"]["default"], "9090")

    def test_rejects_invalid_json_and_document_shape(self) -> None:
        path = self.tmp / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        problems = portainer_template.validate_template(path, ROOT)
        self.assertTrue(any("not valid JSON" in problem for problem in problems), problems)
        problems = self.mutate_template('"version": "3"', '"version": "2"')
        self.assertTrue(any('"version" must be the string "3"' in problem for problem in problems), problems)
        problems = self.mutate_template('"templates": [', '"templates": [], "extra": [')
        self.assertTrue(any("unknown top-level field" in problem for problem in problems), problems)

    def test_rejects_wrong_type_fields_and_secret_values(self) -> None:
        problems = self.mutate_template('"type": 3', '"type": 1')
        self.assertTrue(any("integer 3" in problem for problem in problems), problems)
        problems = self.mutate_template('"title": "Aegis WAF"', '"title": "", "extra": "x"')
        self.assertTrue(any("unknown template field" in problem for problem in problems), problems)
        problems = self.mutate_template('"name": "aegis-waf"', '"name": "Aegis WAF"')
        self.assertTrue(any('"name" must use lowercase' in problem for problem in problems), problems)
        problems = self.mutate_template('"Security"', '"MadeUpCategory"')
        self.assertTrue(any("unknown category" in problem for problem in problems), problems)
        problems = self.mutate_template(
            '"logo": "https://raw.githubusercontent.com/',
            '"logo": "http://example.com/',
        )
        self.assertTrue(any("logo must be" in problem for problem in problems), problems)
        problems = self.mutate_template("Source: https://github.com/nextgridit-team/Aegis-WAF", "Source: elsewhere")
        self.assertTrue(any("description must end with Source" in problem for problem in problems), problems)
        problems = self.mutate_template(
            '"stackfile": "deploy/portainer/compose.yaml"',
            '"stackfile": "compose.yaml"',
        )
        self.assertTrue(any("stackfile must be" in problem for problem in problems), problems)

    def test_rejects_other_form_fields_and_default_password(self) -> None:
        problems = self.mutate_template('"name": "AEGIS_HTTP_PORT"', '"name": "AEGIS_HTTP_PORRT"')
        self.assertTrue(any("missing environment variable AEGIS_HTTP_PORT" in problem for problem in problems), problems)
        self.assertTrue(any("unexpected environment variable AEGIS_HTTP_PORRT" in problem for problem in problems), problems)
        problems = self.mutate_template('"name": "AEGIS_HTTPS_PORT"', '"name": "AEGIS_HTTP_PORT"')
        self.assertTrue(any("duplicate environment variable" in problem for problem in problems), problems)
        problems = self.mutate_template(
            '"name": "DATABASE_PASSWORD",\n          "label": "Database password (required)",',
            '"name": "DATABASE_PASSWORD",\n          "label": "Database password (required)",\n          "default": "changeme",',
        )
        self.assertTrue(any("DATABASE_PASSWORD must have no default value" in problem for problem in problems), problems)
        problems = self.mutate_template(
            '"label": "Database password (required)"',
            '"label": "Database password"',
        )
        self.assertTrue(any("must mark it as (required)" in problem for problem in problems), problems)

    def test_rejects_bad_port_defaults_and_missing_setup_help(self) -> None:
        problems = self.mutate_template('"default": "80"', '"default": "8080"')
        self.assertTrue(any("AEGIS_HTTP_PORT default must be 80" in problem for problem in problems), problems)
        problems = self.mutate_template('"default": "443"', '"default": "80"')
        self.assertTrue(any("AEGIS_HTTPS_PORT default must be 443" in problem for problem in problems), problems)
        self.assertTrue(any("not distinct" in problem for problem in problems), problems)
        problems = self.mutate_template("cat /config/bootstrap_secret", "cat /config/setup")
        self.assertTrue(any("bootstrap_secret" in problem for problem in problems), problems)
        problems = self.mutate_template("<b>Console</b>", "<b>Shell</b>")
        self.assertTrue(any("Containers and Console" in problem for problem in problems), problems)
        problems = self.mutate_template(
            "https://github.com/nextgridit-team/Aegis-WAF/blob/main/docs/portainer.md",
            "https://example.com/portainer",
        )
        self.assertTrue(any("note must link" in problem for problem in problems), problems)

    def test_rejects_invalid_or_changed_stack_file(self) -> None:
        problems = self.mutate_stack(
            '    image: ghcr.io/nextgridit-team/aegis-waf:latest',
            '    image: "unterminated',
        )
        self.assertTrue(any("unterminated double-quoted string" in problem for problem in problems), problems)
        problems = self.mutate_stack("    restart: unless-stopped", "    restart unless-stopped")
        self.assertTrue(any("expected 'key: value'" in problem for problem in problems), problems)

    def test_rejects_image_port_and_setting_differences(self) -> None:
        problems = self.mutate_stack("aegis-waf:latest", "aegis-waf:stable")
        self.assertTrue(any("app image must match compose.yaml" in problem for problem in problems), problems)
        self.assertTrue(any("app image must follow latest" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            '"${AEGIS_HTTP_PORT:-80}:8080"',
            '"${AEGIS_HTTP_PORT:-80}:8081"',
        )
        self.assertTrue(any("container ports must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            '"${AEGIS_HTTP_PORT:-80}:8080"',
            '"${AEGIS_HTTP_PORT:-8080}:8080"',
        )
        self.assertTrue(any("host default must be 80" in problem for problem in problems), problems)
        problems = self.mutate_stack("    MANAGEMENT_TLS: auto", "    MANAGEMENT_TLS: false")
        self.assertTrue(any("MANAGEMENT_TLS must be 'auto'" in problem for problem in problems), problems)
        problems = self.mutate_stack("      TMPDIR: /tmp", "      TMPDIR: /var/tmp")
        self.assertTrue(any("TMPDIR must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack("image: postgres:18-alpine", "image: postgres:17-alpine")
        self.assertTrue(any("db image must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack("      POSTGRES_DB: aegis_waf", "      POSTGRES_DB: aegis")
        self.assertTrue(any("POSTGRES_DB must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack("      interval: 5s", "      interval: 10s")
        self.assertTrue(any("healthcheck interval must match compose.yaml" in problem for problem in problems), problems)

    def test_rejects_isolation_and_volume_weakening(self) -> None:
        problems = self.mutate_stack(
            "    read_only: true",
            "    read_only: true\n    privileged: true",
        )
        self.assertTrue(any("privileged mode" in problem for problem in problems), problems)
        problems = self.mutate_stack("    read_only: true", "    read_only: false")
        self.assertTrue(any("read_only: true" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "    cap_drop: [ALL]",
            "    cap_drop: [ALL]\n    cap_add: [NET_ADMIN]",
        )
        self.assertTrue(any("must not add capabilities" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            '    security_opt: ["no-new-privileges:true"]',
            '    security_opt: ["seccomp=unconfined"]',
        )
        self.assertTrue(any("security_opt must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "    tmpfs:\n      - /tmp:rw,noexec,nosuid,size=32m,mode=1777\n",
            "",
        )
        self.assertTrue(any("tmpfs must match compose.yaml" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "  db:\n    image: postgres:18-alpine\n    restart: unless-stopped",
            "  db:\n    image: postgres:18-alpine\n    restart: unless-stopped\n    ports:\n      - \"5432:5432\"",
        )
        self.assertTrue(any("db must not publish ports" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "      - postgres-data:/var/lib/postgresql",
            "      - ./data:/var/lib/postgresql",
        )
        self.assertTrue(any("must be a named volume" in problem for problem in problems), problems)
        problems = self.mutate_stack("      - aegis-config:/config", "      - ./config:/config")
        self.assertTrue(any("must be a named volume" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "volumes:\n  aegis-config:\n  postgres-data:",
            "volumes:\n  aegis-config:",
        )
        self.assertTrue(any("not declared under top-level volumes" in problem for problem in problems), problems)

    def test_rejects_app_user_override(self) -> None:
        problems = self.mutate_stack(
            "    read_only: true",
            "    read_only: true\n    user: \"0:0\"",
        )
        self.assertTrue(any("app must not set user" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "    read_only: true",
            "    read_only: true\n    user: \"10001:10001\"",
        )
        self.assertTrue(any("app must not set user" in problem for problem in problems), problems)

    def test_requires_clear_password_refusal(self) -> None:
        problems = self.mutate_stack(
            '    DATABASE_PASSWORD: "${DATABASE_PASSWORD:?Set a database password before deploying}"',
            '    DATABASE_PASSWORD: "changeme"',
        )
        self.assertTrue(any("a blank password stops with a clear message" in problem for problem in problems), problems)
        problems = self.mutate_stack(
            "Set a database password before deploying",
            "Set a password before deploying",
        )
        self.assertTrue(any("refusal message must name the database password" in problem for problem in problems), problems)

    def test_requires_image_config_directory_for_named_volume(self) -> None:
        self.assertEqual(portainer_template.check_image_config_dir(DOCKERFILE), [])
        original = DOCKERFILE.read_text(encoding="utf-8")
        path = self.tmp / "Dockerfile"
        path.write_text(
            original.replace("&& mkdir -p /config && chown 10001:10001 /config && chmod 0700 /config", ""),
            encoding="utf-8",
        )
        problems = portainer_template.check_image_config_dir(path)
        self.assertTrue(any("must create /config" in problem for problem in problems), problems)
        path.write_text(
            original.replace("chown 10001:10001 /config", "chown 0:0 /config"),
            encoding="utf-8",
        )
        problems = portainer_template.check_image_config_dir(path)
        self.assertTrue(any("must chown /config to the image user" in problem for problem in problems), problems)
        path.write_text(
            original.replace("chmod 0700 /config", "chmod 0777 /config"),
            encoding="utf-8",
        )
        problems = portainer_template.check_image_config_dir(path)
        self.assertTrue(any("must chmod /config to 0700" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
