"""Self-test for the new-user path harness (no Docker needed).

The harness reads its commands from the guides and fails when a guide moves:
these tests pin the real repository's commands, prove small guide mutations
fail loudly, and cover the output parsing, log scan, request path, backup
name, image list and command-line validation.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import new_user_path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = Path(new_user_path.__file__)
GUIDES = ("README.md", "docs/getting-started.md", "docs/updating.md")


class GuideCommandTest(unittest.TestCase):
    """The commands come from the guides themselves."""

    def test_real_guides_give_the_new_user_commands(self):
        commands = new_user_path.read_guide_commands(ROOT)
        self.assertEqual(
            commands.install,
            "curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh",
        )
        self.assertEqual(commands.install_piped, commands.install.replace("| sh", "| sh -s --"))
        self.assertEqual(commands.version_stable, "stable")
        self.assertRegex(commands.version_tag, r"^v\d+\.\d+\.\d+$")
        self.assertIn("docker compose up -d --pull always --no-deps --wait app", commands.update)
        self.assertEqual(commands.stop.splitlines()[-1], "docker compose down")
        self.assertEqual(commands.start, "docker compose up -d --wait")
        self.assertIn("pg_dump -U aegis_waf -d aegis_waf -Fc", commands.backup)
        self.assertIn("rm -rf ~/aegis-waf", commands.remove)
        self.assertEqual(commands.test_request, "?test=<script>alert(1)</script>")

    def test_install_command_adds_only_guide_options(self):
        commands = new_user_path.read_guide_commands(ROOT)
        defaults = new_user_path.Ports()
        self.assertEqual(new_user_path.install_command_for(commands, "latest", defaults), commands.install)
        self.assertEqual(defaults.overrides(), [])
        stable = new_user_path.install_command_for(commands, commands.version_stable, defaults)
        self.assertEqual(stable, commands.install_piped + " --version stable")
        tagged = new_user_path.install_command_for(commands, commands.version_tag, defaults)
        self.assertEqual(tagged, commands.install_piped + " --version " + commands.version_tag)
        ports = new_user_path.Ports(18080, 18443, 19090)
        self.assertEqual(
            new_user_path.install_command_for(commands, "latest", ports),
            commands.install_piped + " --http-port 18080 --https-port 18443 --management-port 19090",
        )
        guide = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
        for option in ports.overrides()[::2]:
            self.assertIn(f"`{option} ", guide)

    def test_parse_options_reads_ports_and_report(self):
        options = new_user_path.parse_options(["--http-port", "18080", "--report", "/tmp/aegis-report.json"])
        self.assertEqual(options.ports, new_user_path.Ports(18080, 443, 9090))
        self.assertEqual(options.report, "/tmp/aegis-report.json")
        self.assertEqual(new_user_path.parse_options([]), new_user_path.Options())

    def test_bad_option_prints_usage_and_exits_2(self):
        for arguments in (["--http-port", "0"], ["--http-port", "abc"], ["--unknown", "x"]):
            result = subprocess.run(
                [sys.executable, str(HARNESS), *arguments],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(result.returncode, 2, arguments)
            self.assertIn("Usage:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_help_lists_every_option(self):
        result = subprocess.run([sys.executable, str(HARNESS), "--help"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(result.returncode, 0)
        for option in ("--report", "--http-port", "--https-port", "--management-port", "--help"):
            self.assertIn(option, result.stdout)

    def test_browser_script_is_declared_outside_the_browser_suites(self):
        script = (ROOT / "tests" / "new_user_path.cjs").read_text(encoding="utf-8")
        header = script.splitlines()[0]
        self.assertTrue(header.startswith('/* aegis-browser-suite: {"skip":'), header)
        self.assertIn("tests/new_user_path.py", header)


class GuideDriftTest(unittest.TestCase):
    """A guide that is out of date fails the run."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="aegis-new-user-path-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for relative in GUIDES:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)

    def assert_drift_fails(self, relative, old, new, message):
        target = self.root / relative
        original = target.read_text(encoding="utf-8")
        self.assertIn(old, original)
        target.write_text(original.replace(old, new), encoding="utf-8")
        self.addCleanup(target.write_text, original, encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, message):
            new_user_path.read_guide_commands(self.root)

    def test_a_changed_install_command_fails(self):
        self.assert_drift_fails(
            "docs/getting-started.md",
            "curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh",
            "curl -sSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh",
            "different one-line install commands",
        )

    def test_a_missing_version_option_fails(self):
        self.assert_drift_fails("docs/getting-started.md", "`--version stable`", "the stable tag", "no longer names")

    def test_a_missing_version_tag_example_fails(self):
        self.assert_drift_fails("README.md", "`--version v1.0.0`", "a version tag", "no longer names an example version tag")

    def test_a_changed_update_command_fails(self):
        self.assert_drift_fails(
            "docs/updating.md",
            "cd ~/aegis-waf && docker compose up -d --pull always --no-deps --wait app",
            "cd ~/aegis-waf && docker compose up -d --pull always --no-deps --wait app --quiet",
            "different update commands",
        )

    def test_a_changed_backup_command_fails(self):
        self.assert_drift_fails("docs/updating.md", "-Fc", "-Fp", "different backup commands")

    def test_a_changed_remove_command_fails(self):
        self.assert_drift_fails(
            "docs/getting-started.md",
            "rm -rf ~/aegis-waf",
            "rm -rf ~/elsewhere",
            "expected one shell block",
        )

    def test_a_changed_test_request_fails(self):
        self.assert_drift_fails("README.md", "`?test=<script>alert(1)</script>`", "`?probe=1`", "no longer names the marked test request")

    def test_a_changed_options_table_fails(self):
        self.assert_drift_fails("docs/getting-started.md", "| `--version <tag>` |", "| `--version tag` |", "no longer documents")

    def test_a_missing_guide_fails(self):
        (self.root / "docs/updating.md").unlink()
        with self.assertRaisesRegex(AssertionError, "the guide docs/updating.md is missing"):
            new_user_path.read_guide_commands(self.root)


class OutputAndLogTest(unittest.TestCase):
    """Output parsing, the log scan and the helper values."""

    def test_dashboard_address_parses_https_ipv6_and_localhost(self):
        output = "Aegis is running.\n\nDashboard:  https://[fd00::5]:9443/\nSetup code: abc\n"
        self.assertEqual(new_user_path.dashboard_from_output(output), ("https", "[fd00::5]", "9443"))
        self.assertEqual(new_user_path.dashboard_from_output("Dashboard:  http://localhost:9090/"), ("http", "localhost", "9090"))
        with self.assertRaisesRegex(AssertionError, "no Dashboard address"):
            new_user_path.dashboard_from_output("Aegis install: stopped")

    def test_printed_update_command_matches_the_guide(self):
        guide = new_user_path.read_guide_commands(ROOT)
        output = (
            "To update Aegis to the newest build of this tag, run:\n"
            "  cd /tmp/example/aegis-waf && docker compose up -d --pull always --no-deps --wait app\n\n"
            "Dashboard:  https://192.0.2.10:9090/\n"
        )
        printed = new_user_path.printed_update_command(output)
        self.assertEqual(new_user_path.compose_part(printed), new_user_path.compose_part(guide.update))
        with self.assertRaisesRegex(AssertionError, "no update command"):
            new_user_path.printed_update_command("Aegis is running.")

    def test_setup_code_must_match_the_secret_file(self):
        with tempfile.TemporaryDirectory(prefix="aegis-new-user-path-secret-") as tmp:
            directory = Path(tmp)
            (directory / "secrets").mkdir()
            (directory / "secrets" / "bootstrap_secret").write_text("abc123\n", encoding="utf-8")
            self.assertEqual(new_user_path.setup_code_from_output("Setup code: abc123\n", directory), "abc123")
            with self.assertRaisesRegex(AssertionError, "differs from secrets/bootstrap_secret"):
                new_user_path.setup_code_from_output("Setup code: other\n", directory)
            with self.assertRaisesRegex(AssertionError, "has no setup code"):
                new_user_path.setup_code_from_output("nothing here", directory)

    def test_redact_setup_code_hides_the_value(self):
        self.assertEqual(new_user_path.redact_setup_code("Setup code: topsecret\n"), "Setup code: ***\n")

    def test_marked_request_path_percent_encodes_the_readme_query(self):
        commands = new_user_path.read_guide_commands(ROOT)
        self.assertEqual(new_user_path.marked_request_path(commands.test_request), "/?test=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        with self.assertRaisesRegex(AssertionError, "not a query"):
            new_user_path.marked_request_path("test=1")

    def test_dump_name_comes_from_the_backup_command(self):
        self.assertEqual(new_user_path.dump_name("umask 077\ndocker compose exec -T db pg_dump -Fc > backup.dump"), "backup.dump")
        with self.assertRaisesRegex(AssertionError, "names no output file"):
            new_user_path.dump_name("docker compose exec -T db pg_dump -Fc")

    def test_application_log_scan_flags_warn_and_error_records(self):
        log = "\n".join(
            [
                json.dumps({"level": "INFO", "msg": "server started", "error": "plain text is fine"}),
                json.dumps({"level": "WARN", "msg": "something odd"}),
                json.dumps({"level": "ERROR", "msg": "broken"}),
                json.dumps({"level": "DEBUG", "msg": "detail"}),
                "",
            ]
        )
        problems = new_user_path.app_log_problems(log)
        self.assertEqual(len(problems), 2)
        self.assertIn("something odd", problems[0])
        self.assertIn("broken", problems[1])
        self.assertEqual(new_user_path.app_log_problems(json.dumps({"level": "INFO", "msg": "ok"})), [])
        self.assertEqual(new_user_path.app_log_problems("panic: ERROR in startup"), ["panic: ERROR in startup"])

    def test_database_log_scan_flags_postgres_severities(self):
        log = "\n".join(
            [
                "2026-12-31 05:00:00.000 UTC [1] LOG:  starting PostgreSQL 18.0",
                "2026-12-31 05:00:00.100 UTC [1] WARNING:  something",
                "2026-12-31 05:00:00.200 UTC [1] ERROR:  relation missing",
                "initdb: warning: enabling trust",
            ]
        )
        problems = new_user_path.db_log_problems(log)
        self.assertEqual(len(problems), 2)
        self.assertTrue(problems[0].endswith("WARNING:  something"))
        self.assertTrue(problems[1].endswith("ERROR:  relation missing"))

    def test_images_match_the_repository_compose_file(self):
        compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertEqual(new_user_path.aegis_image("latest"), "ghcr.io/nextgridit-team/aegis-waf:latest")
        self.assertIn(new_user_path.IMAGE, compose)
        self.assertIn("image: " + new_user_path.POSTGRES_IMAGE, compose)

    def test_read_env_value_reads_a_key(self):
        with tempfile.TemporaryDirectory(prefix="aegis-new-user-path-env-") as tmp:
            path = Path(tmp) / ".env"
            path.write_text("# comment\nAEGIS_IMAGE=ghcr.io/example/waf:latest\nCOMPOSE_FILE=a:b\n", encoding="utf-8")
            self.assertEqual(new_user_path.read_env_value(path, "AEGIS_IMAGE"), "ghcr.io/example/waf:latest")
            self.assertEqual(new_user_path.read_env_value(path, "MISSING"), "")

    def test_private_address_range_check(self):
        for address in ("10.0.0.5", "172.16.4.2", "192.168.1.20"):
            self.assertTrue(new_user_path._is_private(address), address)
        for address in ("203.0.113.10", "127.0.0.1", "172.32.0.1", "not-an-address"):
            self.assertFalse(new_user_path._is_private(address), address)


if __name__ == "__main__":
    unittest.main()
