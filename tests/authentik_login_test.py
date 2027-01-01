#!/usr/bin/env python3
"""Guard the real Authentik login harness, its workflow and its guide.

The test runs without Docker. It checks the nightly workflow's schedule,
permissions, pinned actions and artifact rules; the Compose topology's fixed
official images and private network; the generated certificates when OpenSSL
is present; and the guide text that documents the two setups and the failure
messages.
"""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any

import authentik_login_lib as lib

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "nightly-authentik.yml"
WORKFLOWS = ROOT / ".github" / "workflows"
GUIDE = ROOT / "docs" / "authentik.md"

_BRIDGE = Path(__file__).resolve().parent / "nightly-browser_test.py"
_SPEC = importlib.util.spec_from_file_location("nightly_browser_test", _BRIDGE)
assert _SPEC is not None and _SPEC.loader is not None
nbt = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(nbt)

_HARNESS = Path(__file__).resolve().parent / "authentik-login.py"
_HARNESS_SPEC = importlib.util.spec_from_file_location("authentik_login_harness", _HARNESS)
assert _HARNESS_SPEC is not None and _HARNESS_SPEC.loader is not None
harness = importlib.util.module_from_spec(_HARNESS_SPEC)
_HARNESS_SPEC.loader.exec_module(harness)

_DRIVER = Path(__file__).resolve().parent / "authentik_login_driver.py"
_DRIVER_SPEC = importlib.util.spec_from_file_location("authentik_login_driver", _DRIVER)
assert _DRIVER_SPEC is not None and _DRIVER_SPEC.loader is not None
driver = importlib.util.module_from_spec(_DRIVER_SPEC)
_DRIVER_SPEC.loader.exec_module(driver)

PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
CRON = re.compile(r"^(\d+) (\d+) \* \* \*$")
VERSION = re.compile(r"^\d{4}\.\d+\.\d+$")


def authentik_job(workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the workflow's authentik-login job mapping."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("workflow has no jobs mapping")
    job = jobs.get("authentik-login")
    if not isinstance(job, dict):
        raise AssertionError("workflow has no authentik-login job")
    return job


def nightly_cron(workflow: dict[str, Any]) -> tuple[int, int]:
    """Return the minute and hour of the single daily cron trigger."""
    triggers = workflow.get("on")
    if not isinstance(triggers, dict) or set(triggers) != {"schedule", "workflow_dispatch"}:
        raise AssertionError(f"unexpected workflow triggers: {triggers!r}")
    schedule = triggers.get("schedule")
    if not isinstance(schedule, list) or len(schedule) != 1:
        raise AssertionError(f"expected one schedule entry, found {schedule!r}")
    entry = schedule[0]
    cron = entry.get("cron") if isinstance(entry, dict) else None
    match = CRON.match(cron) if isinstance(cron, str) else None
    if match is None:
        raise AssertionError(f"invalid nightly cron: {entry!r}")
    return int(match.group(1)), int(match.group(2))


def check_read_only(workflow: dict[str, Any]) -> None:
    """Require read-only permissions, a 60-minute limit and no secrets."""
    if workflow.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"top-level permissions drifted: {workflow.get('permissions')!r}")
    job = authentik_job(workflow)
    if job.get("permissions") != {"contents": "read"}:
        raise AssertionError(f"job permissions drifted: {job.get('permissions')!r}")
    if job.get("timeout-minutes") != 60:
        raise AssertionError(f"job timeout-minutes drifted: {job.get('timeout-minutes')!r}")
    checkout = nbt.step_using(workflow, "actions/checkout@")
    settings = checkout.get("with")
    if not isinstance(settings, dict) or settings.get("persist-credentials") is not False:
        raise AssertionError("checkout step must set persist-credentials: false")
    for text in nbt.iter_strings(workflow):
        if "secrets." in text:
            raise AssertionError(f"workflow references a secret: {text!r}")
    if nbt.has_key(workflow, "continue-on-error"):
        raise AssertionError("workflow sets continue-on-error")


def check_build_and_run(workflow: dict[str, Any]) -> None:
    """Require a loaded image build and the real Authentik command with output capture."""
    check_image_build(workflow)
    check_suite_command(workflow)


def check_image_build(workflow: dict[str, Any]) -> None:
    """Require the image build step to load a uniquely tagged local image."""
    build = nbt.step_using(workflow, "docker/build-push-action@")
    settings = build.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("image build step has no with mapping")
    if settings.get("load") is not True or settings.get("push") is not False:
        raise AssertionError("image build step must load the image and not push")
    if settings.get("tags") != "aegis-waf:authentik-login":
        raise AssertionError(f"image build tag drifted: {settings.get('tags')!r}")


def check_suite_command(workflow: dict[str, Any]) -> None:
    """Require the nightly step to run the harness with pipefail and a log tee."""
    env = authentik_job(workflow).get("env")
    if not isinstance(env, dict) or env.get("AUTHENTIK_ARTIFACT_DIR") != "/tmp/aegis-authentik-login":
        raise AssertionError(f"artifact directory env drifted: {env!r}")
    lines = nbt.run_lines(workflow)
    command = ("python3 tests/authentik-login.py --image aegis-waf:authentik-login "
               "--no-build --report \"$AUTHENTIK_ARTIFACT_DIR/report.json\"")
    if not any(command in line for line in lines):
        raise AssertionError("workflow does not run the real Authentik suite")
    if not any("pipefail" in line for line in lines):
        raise AssertionError("suite step does not set pipefail")
    if not any("| tee " in line for line in lines):
        raise AssertionError("suite output is not teed to the artifact directory")


def check_failure_artifact(workflow: dict[str, Any]) -> None:
    """Require a seven-day artifact upload on failure with the report."""
    upload = nbt.step_using(workflow, "actions/upload-artifact@")
    if upload.get("if") != "always()":
        raise AssertionError("artifact upload step is not conditional on always()")
    settings = upload.get("with")
    if not isinstance(settings, dict):
        raise AssertionError("artifact upload step has no with mapping")
    if settings.get("retention-days") != 7:
        raise AssertionError(f"artifact retention drifted: {settings.get('retention-days')!r}")
    if settings.get("path") != "/tmp/aegis-authentik-login":
        raise AssertionError(f"artifact path drifted: {settings.get('path')!r}")


def check_pinned(workflow: dict[str, Any]) -> None:
    """Require every action reference to be pinned to a full commit sha."""
    used = nbt.uses_values(workflow)
    if not used:
        raise AssertionError("workflow uses no actions")
    for action in used:
        if not PINNED.match(action):
            raise AssertionError(f"action is not pinned to a commit: {action!r}")


def fake_values() -> dict[str, str]:
    """Return placeholder values with every key the Compose builder needs."""
    keys = ("postgres_password", "database_url", "encryption_key", "bootstrap_secret",
            "authentik_db_password", "authentik_secret_key", "authentik_bootstrap_token",
            "authentik_bootstrap_password", "aegis_admin_user", "aegis_admin_password",
            "alice_password", "bob_password", "app1_secret", "app2_secret",
            "app1_client_secret")
    return {key: "synthetic-value" for key in keys}


def fake_paths() -> dict[str, Path]:
    """Return placeholder fixture paths for the Compose builder."""
    names = ("cert_dir", "out_dir", "driver_script", "app_script", "nginx_conf",
             "haproxy_conf", "override")
    return {name: Path("/tmp") / name for name in names}


class AuthentikWorkflowTests(unittest.TestCase):
    """The nightly Authentik workflow stays manual, read-only and bounded."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = nbt.parse_workflow(cls.text)

    def test_scheduled_every_night_and_startable_by_hand(self) -> None:
        nightly_cron(self.workflow)

    def test_read_only_no_secrets_and_sixty_minute_limit(self) -> None:
        check_read_only(self.workflow)

    def test_builds_its_own_image_and_runs_the_real_suite(self) -> None:
        check_build_and_run(self.workflow)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        check_pinned(self.workflow)

    def test_failure_is_red_and_artifacts_are_kept_for_seven_days(self) -> None:
        check_failure_artifact(self.workflow)

    def test_does_not_gate_merges_or_image_publication(self) -> None:
        self.assertEqual(nbt.referencing_workflows(WORKFLOWS, WORKFLOW), [])


class AuthentikGuardTests(unittest.TestCase):
    """Seeded workflow drift that the guard must catch."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def mutated(self, old: str, new: str) -> dict[str, Any]:
        """Parse the real workflow with one exact line replacement."""
        self.assertIn(old, self.text)
        return nbt.parse_workflow(self.text.replace(old, new, 1))

    def test_comment_cannot_satisfy_timeout_limit(self) -> None:
        workflow = self.mutated("    timeout-minutes: 60\n", "    # timeout-minutes: 60\n")
        with self.assertRaisesRegex(AssertionError, "timeout-minutes"):
            check_read_only(workflow)

    def test_comment_cannot_satisfy_artifact_retention(self) -> None:
        workflow = self.mutated("          retention-days: 7\n",
                                "          # retention-days: 7\n")
        with self.assertRaisesRegex(AssertionError, "retention"):
            check_failure_artifact(workflow)

    def test_comment_cannot_satisfy_image_load(self) -> None:
        workflow = self.mutated("          load: true\n", "          # load: true\n")
        with self.assertRaisesRegex(AssertionError, "load"):
            check_build_and_run(workflow)

    def test_comment_cannot_satisfy_the_schedule(self) -> None:
        workflow = self.mutated("    - cron: '23 5 * * *'\n", "    # - cron: '23 5 * * *'\n")
        with self.assertRaisesRegex(AssertionError, "schedule"):
            nightly_cron(workflow)

    def test_unpinned_action_is_caught(self) -> None:
        unpinned = self.text.replace(
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
            "      - uses: actions/checkout@v7\n", 1)
        with self.assertRaisesRegex(AssertionError, "not pinned"):
            check_pinned(nbt.parse_workflow(unpinned))

    def test_yaml_workflow_naming_the_suite_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflow = root / "nightly-authentik.yml"
            workflow.write_text(self.text, encoding="utf-8")
            (root / "other.yml").write_text(
                "jobs:\n  call:\n    uses: ./.github/workflows/nightly-authentik.yml\n",
                encoding="utf-8")
            self.assertEqual(nbt.referencing_workflows(root, workflow), ["other.yml"])


class AuthentikTopologyTests(unittest.TestCase):
    """The Compose fixture uses fixed official images and a private network."""

    def setUp(self) -> None:
        self.document = lib.compose_document("aegis-waf:test", fake_values(), fake_paths())
        services = self.document.get("services")
        self.assertIsInstance(services, dict)
        self.services: dict[str, Any] = services

    def test_authentik_version_and_images_are_fixed_and_official(self) -> None:
        self.assertRegex(lib.AUTHENTIK_VERSION, VERSION)
        self.assertEqual(lib.AUTHENTIK_SERVER_IMAGE,
                         "ghcr.io/goauthentik/server:" + lib.AUTHENTIK_VERSION)
        self.assertEqual(lib.AUTHENTIK_PROXY_IMAGE,
                         "ghcr.io/goauthentik/proxy:" + lib.AUTHENTIK_VERSION)
        for name in ("authentik-server", "authentik-worker"):
            self.assertEqual(self.services[name]["image"], lib.AUTHENTIK_SERVER_IMAGE)
        self.assertEqual(self.services["outpost"]["image"], lib.AUTHENTIK_PROXY_IMAGE)
        for name in ("db", "authentik-db", "authentik-redis", "auth-nginx", "app-tls",
                     "app1", "app2", "driver"):
            self.assertIn(":", self.services[name]["image"])

    def test_network_is_internal_and_no_port_is_published(self) -> None:
        networks = self.document.get("networks")
        self.assertEqual(networks, {"default": {"internal": True}})
        for name, service in self.services.items():
            with self.subTest(service=name):
                self.assertNotIn("ports", service)
                self.assertNotIn("network_mode", service)

    def test_hostnames_alias_the_tls_front_and_services(self) -> None:
        self.assertEqual(self.services["auth-nginx"]["networks"]["default"]["aliases"],
                         [lib.AUTH_HOST])
        self.assertEqual(self.services["app-tls"]["networks"]["default"]["aliases"],
                         [lib.APP_HOST, lib.APP2_HOST])
        self.assertEqual(self.services["app1"]["environment"]["APP_ROLE"], "oidc")
        self.assertEqual(self.services["app1"]["environment"]["APP_ISSUER"],
                         f"https://{lib.AUTH_HOST}/application/o/app1-portal/")
        self.assertEqual(self.services["app2"]["environment"]["APP_ROLE"], "proxy")
        outpost = self.services["outpost"]["environment"]
        self.assertEqual(outpost["AUTHENTIK_HOST"], "http://authentik-server:9000")
        self.assertEqual(outpost["AUTHENTIK_HOST_BROWSER"], "https://" + lib.AUTH_HOST)
        self.assertEqual(outpost["AUTHENTIK_INSECURE"], "false")

    def test_server_base_url_and_cleanup_volumes_are_present(self) -> None:
        environment = self.services["authentik-server"]["environment"]
        self.assertEqual(environment["AUTHENTIK_WEB__BASE_URL"], "https://" + lib.AUTH_HOST)
        self.assertEqual(environment["AUTHENTIK_ERROR_REPORTING__ENABLED"], "false")
        self.assertEqual(set(self.document.get("volumes", {})), {"aegis_data", "authentik_data"})
        self.assertEqual(lib.AUTH_HOST, "auth.example.com")


class AuthentikDocsTests(unittest.TestCase):
    """The guide, README link and troubleshooting messages stay in place."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.guide = GUIDE.read_text(encoding="utf-8")
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_readme_login_section_links_the_guide(self) -> None:
        section = self.readme.split("### Put a login in front of your apps", 1)[1].split("###", 1)[0]
        self.assertIn("[Put applications behind an Authentik login](docs/authentik.md)", section)

    def test_guide_index_and_development_mention_the_guide(self) -> None:
        index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        self.assertIn("[Authentik login guide](authentik.md)", index)
        development = (ROOT / "docs" / "development.md").read_text(encoding="utf-8")
        self.assertIn("tests/authentik-login.py", development)

    def test_guide_covers_both_setups_version_and_commands(self) -> None:
        for phrase in ("## Setup 1: an application with its own OIDC login",
                       "## Setup 2: an application with no login or a proxy-only login",
                       "2026.11.1", "tests/authentik-login.py", "__aegis/auth/logout",
                       "identity headers", "signed token"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, self.guide)
        self.assertIn("python3 tests/authentik-login.py --no-build", self.guide)

    def test_guide_names_each_common_failure_message(self) -> None:
        messages = (
            "Redirect URI Error",
            "The request fails due to a missing, invalid, or mismatching redirection URI",
            "identity token verification failed",
            "Check the certificate and system clock",
            "Provider certificate issuer is not trusted",
            "application authentication unavailable; retry shortly",
            "identity does not belong to an allowed group",
            "Include claims in id_token",
            "ERR_TOO_MANY_REDIRECTS",
            "too many sign-in attempts; retry shortly",
        )
        for message in messages:
            with self.subTest(message=message):
                self.assertIn(message, self.guide)


class AuthentikHarnessSelfTests(unittest.TestCase):
    """The harness entry point, certificates and cleanup behave as documented."""

    def test_cli_help_options_and_examples(self) -> None:
        script = ROOT / "tests" / "authentik-login.py"
        completed = subprocess.run([sys.executable, str(script)], cwd=ROOT,
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("usage:", completed.stdout)
        self.assertIn("--no-build", completed.stdout)
        self.assertIn("--report", completed.stdout)
        self.assertIn("Examples:", completed.stdout)
        completed = subprocess.run([sys.executable, str(script), "--help"], cwd=ROOT,
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0)
        self.assertIn("--image", completed.stdout)

    def test_cleanup_removes_project_resources(self) -> None:
        source = (ROOT / "tests" / "authentik_login_lib.py").read_text(encoding="utf-8")
        for needle in ("down", "\"-v\"", "\"--remove-orphans\"", "docker\", \"rm\", \"-f\"",
                       "\"network\", \"volume\""):
            with self.subTest(needle=needle):
                self.assertIn(needle, source)

    def test_generated_certificates_cover_both_hosts(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl is not available")
        with tempfile.TemporaryDirectory() as directory:
            certs = lib.generate_certificates(Path(directory))
            text = certs["auth_crt"].read_text(encoding="utf-8")
            result = subprocess.run(["openssl", "x509", "-in", str(certs["auth_crt"]),
                                     "-noout", "-text"], capture_output=True, text=True,
                                    timeout=30, check=True)
            self.assertIn("DNS:auth.example.com", result.stdout)
            self.assertIn("Authority Key Identifier", result.stdout)
            self.assertTrue(text.startswith("-----BEGIN CERTIFICATE-----"))
            app_text = subprocess.run(["openssl", "x509", "-in", str(certs["app_crt"]),
                                       "-noout", "-text"], capture_output=True, text=True,
                                      timeout=30, check=True).stdout
            self.assertIn("DNS:app.example.com", app_text)
            self.assertIn("DNS:app2.example.com", app_text)

    def test_write_report_creates_parents_and_trailing_newline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "nested" / "report.json"
            report = {"harness": "authentik login", "checks": ["check"], "passed": 1}
            harness.write_report(str(target), report)
            text = target.read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n"))
            self.assertEqual(json.loads(text), report)

    def test_preflight_failure_is_reported_cleanly(self) -> None:
        args = harness.build_parser().parse_args(["--no-build"])
        report: dict[str, object] = {"passed": 0, "ok": False}
        with mock.patch.object(harness, "require_tools", side_effect=RuntimeError("tools missing")):
            code = harness.run_harness(args, report)
        self.assertEqual(code, 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"], "tools missing")

    def test_image_inspect_failure_carries_detail(self) -> None:
        completed = subprocess.CompletedProcess(
            ["docker"], 1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
        with mock.patch.object(lib, "try_command", return_value=completed):
            with self.assertRaises(RuntimeError) as caught:
                lib.check_image_present("aegis-waf:test")
        self.assertIn("is not present", str(caught.exception))
        self.assertIn("Cannot connect to the Docker daemon", str(caught.exception))


class DefaultsAPI:
    """Authentik list-endpoint double whose flow defaults can appear late."""

    def __init__(self, late_flow: str = "", late_reads: int = 0,
                 scopes: tuple[str, ...] = ("openid", "profile", "email"),
                 certificates: tuple[str, ...] = ("signing-pk",)) -> None:
        """Configure the defaults present and the flow absent for a number of reads."""
        self.late_flow = late_flow
        self.late_reads = late_reads
        self.scopes = scopes
        self.certificates = certificates
        self.flow_reads: dict[str, int] = {}
        self.paths: list[str] = []

    def items(self, path: str) -> list[dict[str, object]]:
        """Return the rows Authentik's list endpoint would answer with."""
        self.paths.append(path)
        if path.startswith("/flows/instances/?slug="):
            slug = path.split("=", 1)[1]
            seen = self.flow_reads.get(slug, 0) + 1
            self.flow_reads[slug] = seen
            if slug == self.late_flow and seen <= self.late_reads:
                return []
            return [{"pk": "pk-" + slug, "slug": slug}]
        if path == "/propertymappings/provider/scope/?page_size=100":
            return [{"pk": "scope-pk-" + name, "scope_name": name, "managed": True}
                    for name in self.scopes]
        if path == "/crypto/certificatekeypairs/?page_size=20":
            return [{"pk": pk} for pk in self.certificates]
        raise AssertionError(f"unexpected Authentik list path {path}")


class AuthentikDefaultsWaitTests(unittest.TestCase):
    """The driver waits for every Authentik default the setup reads."""

    def test_driver_waits_for_a_flow_that_appears_late(self) -> None:
        api = DefaultsAPI(late_flow="default-invalidation-flow", late_reads=1)
        with mock.patch.object(driver.time, "sleep") as sleep:
            defaults = driver.wait_defaults(api, 30, 2.0)
        self.assertEqual(sleep.call_count, 1)
        self.assertEqual(api.flow_reads["default-invalidation-flow"], 2)
        flows = defaults["flows"]
        self.assertEqual(flows["default-invalidation-flow"], "pk-default-invalidation-flow")
        self.assertEqual(flows["default-provider-authorization-implicit-consent"],
                         "pk-default-provider-authorization-implicit-consent")
        self.assertEqual(defaults["scopes"], {
            "openid": "scope-pk-openid",
            "profile": "scope-pk-profile",
            "email": "scope-pk-email",
        })
        self.assertEqual(defaults["signing"], "signing-pk")

    def test_timeout_names_the_missing_flow(self) -> None:
        api = DefaultsAPI(late_flow="default-invalidation-flow", late_reads=99)
        with mock.patch.object(driver.time, "sleep"):
            with self.assertRaises(AssertionError) as caught:
                driver.wait_defaults(api, 4, 1.0)
        message = str(caught.exception)
        self.assertIn("timed out waiting for Authentik defaults", message)
        self.assertIn("flow default-invalidation-flow", message)
        self.assertNotIn("default-provider-authorization-implicit-consent", message)

    def test_reader_names_every_missing_default(self) -> None:
        api = DefaultsAPI(scopes=("openid",), certificates=())
        with self.assertRaises(AssertionError) as caught:
            driver.read_defaults(api)
        message = str(caught.exception)
        self.assertIn("scope profile", message)
        self.assertIn("scope email", message)
        self.assertIn("signing certificate", message)
        self.assertNotIn("scope openid", message)


if __name__ == "__main__":
    unittest.main()
