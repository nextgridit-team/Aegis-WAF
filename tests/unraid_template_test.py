#!/usr/bin/env python3
"""Self-test for the Unraid template validation and the committed template.

The real template and profile must pass, and a set of small mutations must each
fail with the matching reason: invalid XML, an invented environment variable,
privileged mode, a capability, a missing configuration attribute, a colliding
default port, plain HTTP WebUI, the wrong image tag, an unknown category and a
missing backup warning.
"""
from pathlib import Path
import tempfile
import unittest

import unraid_template

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / unraid_template.TEMPLATE_PATH
PROFILE = ROOT / unraid_template.PROFILE_PATH


class UnraidTemplateTest(unittest.TestCase):
    """Validate the committed template and prove each check rejects a mutation."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aegis-unraid-template-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.original = TEMPLATE.read_text(encoding="utf-8")

    def mutate(self, old: str, new: str) -> list[str]:
        """Write a copy with one replacement and return its validation problems."""
        self.assertIn(old, self.original, f"mutation anchor not found: {old!r}")
        changed = self.original.replace(old, new, 1)
        path = self.tmp / "aegis-waf.xml"
        path.write_text(changed, encoding="utf-8")
        return unraid_template.validate_template(path, ROOT)

    def test_committed_template_is_valid(self) -> None:
        problems = unraid_template.validate_template(TEMPLATE, ROOT)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_committed_profile_is_valid(self) -> None:
        problems = unraid_template.validate_profile(PROFILE)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_reads_all_config_entries_for_the_runtime_test(self) -> None:
        spec = unraid_template.load_spec(TEMPLATE)
        self.assertEqual(spec.name, "aegis-waf")
        self.assertEqual(spec.webui, unraid_template.WEBUI)
        self.assertIn("--user=99:100", spec.extra_params)
        targets = {(entry.kind, entry.target) for entry in spec.configs}
        self.assertIn(("Path", "/config"), targets)
        self.assertIn(("Variable", "DATABASE_PASSWORD"), targets)
        self.assertIn(("Port", "9090"), targets)

    def test_rejects_invalid_xml(self) -> None:
        problems = self.mutate("<Name>aegis-waf</Name>", "<Name>aegis & waf</Name>")
        self.assertTrue(any("not valid XML" in problem for problem in problems), problems)

    def test_rejects_unknown_aegis_setting(self) -> None:
        problems = self.mutate(
            'Target="DATABASE_PORT"',
            'Target="DATABASE_PORRT"',
        )
        self.assertTrue(any("DATABASE_PORRT" in problem and "does not exist in Aegis" in problem for problem in problems), problems)

    def test_rejects_privileged_and_added_capability(self) -> None:
        problems = self.mutate(
            "--cap-drop=ALL",
            "--cap-drop=ALL --cap-add=NET_ADMIN",
        )
        self.assertTrue(any("--cap-add=NET_ADMIN" in problem for problem in problems), problems)
        problems = self.mutate("<Privileged>false</Privileged>", "<Privileged>true</Privileged>")
        self.assertTrue(any("Privileged" in problem for problem in problems), problems)

    def test_rejects_missing_config_attribute(self) -> None:
        problems = self.mutate(
            'Name="Appdata" Target="/config" Default="/mnt/user/appdata/aegis-waf" Mode="rw"',
            'Name="Appdata" Target="/config" Default="/mnt/user/appdata/aegis-waf"',
        )
        self.assertTrue(any("missing attributes: Mode" in problem for problem in problems), problems)

    def test_rejects_colliding_port_and_plain_http_webui(self) -> None:
        problems = self.mutate(
            'Name="HTTP port" Target="8080" Default="1880"',
            'Name="HTTP port" Target="8080" Default="80"',
        )
        self.assertTrue(any("collides with Unraid" in problem for problem in problems), problems)
        problems = self.mutate(
            "<WebUI>https://[IP]:[PORT:9090]/</WebUI>",
            "<WebUI>http://[IP]:[PORT:9090]/</WebUI>",
        )
        self.assertTrue(any("WebUI" in problem for problem in problems), problems)

    def test_rejects_other_tags_and_bad_category(self) -> None:
        for tag in ("stable", "v1.1.0"):
            problems = self.mutate("aegis-waf:latest", f"aegis-waf:{tag}")
            self.assertTrue(any("must follow latest" in problem for problem in problems), problems)
        problems = self.mutate("Security: Network:Proxy", "MadeUpCategory:")
        self.assertTrue(any("unknown Community Apps category" in problem for problem in problems), problems)

    def test_community_apps_crypto_category_spelling(self) -> None:
        problems = self.mutate("Security: Network:Proxy Network:Web", "Crypto:")
        self.assertEqual(problems, [], "\n".join(problems))
        problems = self.mutate("Security: Network:Proxy Network:Web", "Crypto Currency:")
        self.assertTrue(any("unknown Community Apps category" in problem for problem in problems), problems)

    def test_rejects_unraid_default_service_ports(self) -> None:
        for port in ("22", "139", "445"):
            with self.subTest(port=port):
                problems = self.mutate(
                    'Name="HTTP port" Target="8080" Default="1880"',
                    f'Name="HTTP port" Target="8080" Default="{port}"',
                )
                self.assertTrue(
                    any(f"default {port} collides with Unraid" in problem for problem in problems),
                    problems,
                )

    def test_rejects_missing_backup_warning_and_profile(self) -> None:
        problems = self.mutate(
            "Back it up together with the database",
            "Keep it somewhere",
        )
        self.assertTrue(any("back it up together with the database" in problem for problem in problems), problems)
        path = self.tmp / "ca_profile.xml"
        path.write_text("<CommunityApplications><Icon>https://example.com/x.png</Icon></CommunityApplications>", encoding="utf-8")
        problems = unraid_template.validate_profile(path)
        self.assertTrue(any("<Profile>" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
