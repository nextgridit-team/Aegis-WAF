#!/usr/bin/env python3
"""Self-test for the release rehearsal script without Docker or a server.

The script's failure reporting, missing-image fetching and protection fixture
creation are exercised with stand-ins for docker and the management API.

Run with: python3 tests/release_rehearsal_test.py (unittest -h shows options).
"""

import argparse
import contextlib
import importlib.util
import io
import json
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "release-rehearsal.py"
_spec = importlib.util.spec_from_file_location("release_rehearsal", HARNESS)
assert _spec is not None and _spec.loader is not None
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


class FakeResult:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class RehearsalTestCase(unittest.TestCase):
    def make_rehearsal(self):
        args = argparse.Namespace(
            image="ghcr.io/nextgridit-team/aegis-waf@sha256:" + "a" * 64,
            previous="ghcr.io/nextgridit-team/aegis-waf@sha256:" + "b" * 64,
            workflow_url="", report="", skip_upgrade=False, skip_restore=False, skip_mcp=False)
        instance = release.Rehearsal(args)
        self.addCleanup(shutil.rmtree, instance.temp, ignore_errors=True)
        return instance


class FailureReportingTests(RehearsalTestCase):
    def test_run_failure_includes_stdout_and_stderr(self):
        with self.assertRaises(RuntimeError) as caught:
            release.run(sys.executable, "-c",
                        "import sys; print('stdout cause'); print('stderr cause', file=sys.stderr); sys.exit(3)")
        message = str(caught.exception)
        self.assertIn("Command failed (3)", message)
        self.assertIn("stdout cause", message)
        self.assertIn("stderr cause", message)

    def test_eventually_timeout_includes_last_error(self):
        def probe():
            raise AssertionError("connection refused by fixture")

        with mock.patch.object(release.time, "sleep", lambda _: None):
            with self.assertRaises(AssertionError) as caught:
                release.eventually(probe, seconds=0.01)
        self.assertIn("timed out waiting for readiness", str(caught.exception))
        self.assertIn("connection refused by fixture", str(caught.exception))

    def test_failure_prints_command_output_and_container_log_tail(self):
        instance = self.make_rehearsal()
        instance.active = "aegis-rehearsal-install-abc123"
        calls = []

        def fake_run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("docker", "ps"):
                return FakeResult(stdout="aegis-app-1\naegis-db-1\n")
            if args[:2] == ("docker", "logs"):
                name = args[-1]
                return FakeResult(stdout=f"out from {name}\n", stderr=f"err from {name}\n")
            raise AssertionError(f"unexpected command: {args}")

        errors = io.StringIO()
        with mock.patch.object(release, "run", fake_run), contextlib.redirect_stderr(errors):
            instance.report_failure(RuntimeError("Command failed (1): docker compose up\napp container exited 1"))
        output = errors.getvalue()
        self.assertIn("app container exited 1", output)
        self.assertIn("out from aegis-app-1", output)
        self.assertIn("err from aegis-db-1", output)
        self.assertIn(("docker", "logs", "--tail", "30", "aegis-app-1"), calls)
        self.assertIn(("docker", "logs", "--tail", "30", "aegis-db-1"), calls)

    def test_failure_report_survives_missing_docker(self):
        instance = self.make_rehearsal()
        instance.active = "aegis-rehearsal-install-abc123"
        errors = io.StringIO()
        with mock.patch.object(release, "run", side_effect=FileNotFoundError("docker")), \
                contextlib.redirect_stderr(errors):
            instance.report_failure(AssertionError("timed out waiting for readiness: boom"))
        self.assertIn("boom", errors.getvalue())


class MainFailureTests(RehearsalTestCase):
    def test_main_prints_the_error_output_in_the_check_detail(self):
        created = []

        class FailingRehearsal:
            def __init__(self, args):
                self.args = args
                self.checks = []
                self.failure = ""
                self.cleaned = False
                created.append(self)

            def provenance(self):
                raise RuntimeError("Command failed (1): docker compose up\napp container exited 1")

            def report_failure(self, error):
                self.failure = str(error)

            def check(self, name, ok, detail=""):
                self.checks.append((name, ok, detail))
                print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" - {detail}" if detail else ""), flush=True)

            def finish(self):
                return {"checks": self.checks, "failed": sum(1 for _, ok, _ in self.checks if not ok)}

            def cleanup(self):
                self.cleaned = True

        stdout = io.StringIO()
        argv = ["release-rehearsal.py", "--image", "ghcr.io/nextgridit-team/aegis-waf@sha256:" + "a" * 64]
        with mock.patch.object(release, "Rehearsal", FailingRehearsal), \
                mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
            status = release.main()
        self.assertEqual(status, 1)
        self.assertIn("app container exited 1", created[0].failure)
        self.assertIn("app container exited 1", created[0].checks[-1][2])
        self.assertIn("app container exited 1", stdout.getvalue())
        self.assertTrue(created[0].cleaned)


class ImageFetchTests(RehearsalTestCase):
    def test_ensure_image_pulls_only_when_missing(self):
        instance = self.make_rehearsal()
        reference = instance.args.image
        calls = []

        def fake_run(*args, **kwargs):
            calls.append(args)
            if args[:3] == ("docker", "image", "inspect"):
                return FakeResult(returncode=1, stderr="Error response from daemon: No such image")
            if args[:2] == ("docker", "pull"):
                return FakeResult()
            raise AssertionError(f"unexpected command: {args}")

        with mock.patch.object(release, "run", fake_run):
            instance.ensure_image(reference)
        self.assertEqual(calls, [("docker", "image", "inspect", reference), ("docker", "pull", reference)])

    def test_ensure_image_skips_pull_when_present(self):
        instance = self.make_rehearsal()
        reference = instance.args.image
        calls = []

        def fake_run(*args, **kwargs):
            calls.append(args)
            return FakeResult()

        with mock.patch.object(release, "run", fake_run):
            instance.ensure_image(reference)
        self.assertEqual(calls, [("docker", "image", "inspect", reference)])

    def test_provenance_fetches_candidate_before_inspecting(self):
        instance = self.make_rehearsal()
        digest = instance.args.image.rsplit("@", 1)[1]
        info = {
            "Id": "sha256:abc",
            "Created": "2026-12-26T00:00:00Z",
            "RepoDigests": [f"ghcr.io/nextgridit-team/aegis-waf@{digest}"],
            "Config": {"Labels": {
                "org.opencontainers.image.revision": "c" * 40,
                "org.opencontainers.image.source": "https://github.com/nextgridit-team/Aegis-WAF",
            }},
        }
        calls = []
        instance.ensure_image = lambda reference: calls.append(("ensure", reference))

        def fake_run(*args, **kwargs):
            calls.append(args)
            if args[:3] == ("docker", "image", "inspect"):
                return FakeResult(stdout=json.dumps([info]))
            raise AssertionError(f"unexpected command: {args}")

        with mock.patch.object(release, "run", fake_run):
            instance.provenance()
        self.assertEqual(calls[0], ("ensure", instance.args.image))

    def test_upgrade_fetches_previous_before_starting(self):
        instance = self.make_rehearsal()
        calls = []

        def stop(reference):
            calls.append(reference)
            raise AssertionError("stop after image fetch")

        instance.ensure_image = stop
        with self.assertRaises(AssertionError):
            instance.upgrade()
        self.assertEqual(calls, [instance.args.previous])


class ProtectionTests(RehearsalTestCase):
    def test_fixture_application_is_created_without_policy_assignment(self):
        instance = self.make_rehearsal()
        instance.install = ("project", instance.temp / "overlay.json", "http://127.0.0.1:1",
                            8080, "password", instance.temp)
        site_payloads = []

        def fake_run(*args, **kwargs):
            if args and args[0] == "openssl":
                Path(args[args.index("-keyout") + 1]).write_text("key")
                Path(args[args.index("-out") + 1]).write_text("cert")
                return FakeResult()
            raise AssertionError(f"unexpected command: {args}")

        def fake_api(base, path, method="GET", body=None, expected=200, **kwargs):
            if path == "/api/certificates":
                return {"id": 11}
            if path == "/api/sites":
                site_payloads.append(body)
                return {"id": 22}
            if path == "/api/rules":
                return {"id": 33}
            if path == "/api/rules/33/activate":
                return {"message": "activated"}
            if path.startswith("/api/access-logs"):
                return {"rows": [{"status": 403, "blocked": True, "rule_results": [{"rule_id": 33}]}]}
            raise AssertionError(f"unexpected API call: {method} {path}")

        def fake_public(port, host, headers=None, path="/"):
            if headers and headers.get("X-Rehearsal") == "block":
                return 403, b""
            return 200, release.UPSTREAM_BODY.encode()

        instance.api = fake_api
        instance.public = fake_public
        with mock.patch.object(release, "run", fake_run):
            instance.protection()
        self.assertEqual(len(site_payloads), 1)
        self.assertEqual(site_payloads[0].get("initial_policy_id"), 0)
        self.assertEqual(instance.site_id, 22)


if __name__ == "__main__":
    unittest.main()
