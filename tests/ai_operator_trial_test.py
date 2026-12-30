#!/usr/bin/env python3
"""Self-test for the AI-operator trial harness (issue #128).

Runs without Docker: the harness's state-directory preparation and teardown
decisions are exercised directly, and subprocess calls are faked so no image,
container or network is touched. Generated keys never appear here.

Run with: python3 tests/ai_operator_trial_test.py
(the Go wrapper tests/ai_operator_trial_test.go runs this through go test).
"""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS = Path(__file__).with_name("ai-operator-trial.py")
spec = importlib.util.spec_from_file_location("ai_operator_trial", HARNESS)
assert spec is not None and spec.loader is not None
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class FakeRun:
    """Replace trial.run: record argv, optionally fail one prefix, return success."""

    def __init__(self, fail_prefix=None):
        self.calls = []
        self.fail_prefix = fail_prefix
        self._original = trial.run
        trial.run = self

    def __call__(self, *args, check=True):
        self.calls.append(args)
        if self.fail_prefix and args[: len(self.fail_prefix)] == self.fail_prefix:
            raise RuntimeError("simulated failure: " + " ".join(args[:3]))
        return subprocess.CompletedProcess(args, returncode=0, stdout="", stderr="")

    def restore(self):
        trial.run = self._original

    def flat(self):
        return [" ".join(call) for call in self.calls]


class PrepareStateDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trial-selftest-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_fresh_path_is_created(self):
        target = Path(self.tmp) / "fresh" / "nested" / "state"
        result = trial.prepare_state_dir(str(target))
        self.assertEqual(result, target.resolve())
        self.assertTrue(target.is_dir())
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o700)

    def test_existing_path_is_reused(self):
        target = Path(self.tmp) / "existing"
        target.mkdir()
        sentinel = target / "operator-note.txt"
        sentinel.write_text("keep me")
        result = trial.prepare_state_dir(str(target))
        self.assertEqual(result, target.resolve())
        self.assertEqual(sentinel.read_text(), "keep me")
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o700)

    def test_unusable_path_fails_with_usage_error(self):
        blocker = Path(self.tmp) / "blocker"
        blocker.write_text("a file, not a directory")
        with self.assertRaises(SystemExit) as caught:
            trial.prepare_state_dir(str(blocker / "state"))
        self.assertIn("--state-dir", str(caught.exception))
        self.assertIn(str(blocker / "state"), str(caught.exception))


class LoadStateTest(unittest.TestCase):
    """load_state fails corrupt harness state with a usage error (issue #139)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trial-selftest-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state_dir = Path(self.tmp) / "state"
        self.state_dir.mkdir()
        self.state_file = self.state_dir / "state.json"

    def test_valid_object_state_loads(self):
        state = {"project": "aegis-operator-trial-abcd1234"}
        self.state_file.write_text(json.dumps(state))
        self.assertEqual(trial.load_state(str(self.state_dir)), state)

    def test_missing_state_fails_with_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            trial.load_state(str(self.state_dir))
        self.assertIn("no trial state", str(caught.exception))

    def test_corrupt_json_fails_with_usage_error_not_traceback(self):
        self.state_file.write_text("{not json")
        with self.assertRaises(SystemExit) as caught:
            trial.load_state(str(self.state_dir))
        message = str(caught.exception)
        self.assertIn("cannot load state", message)
        self.assertIn(str(self.state_file), message)

    def test_non_object_state_fails_with_usage_error_not_traceback(self):
        self.state_file.write_text("[1,2]")
        with self.assertRaises(SystemExit) as caught:
            trial.load_state(str(self.state_dir))
        message = str(caught.exception)
        self.assertIn("cannot load state", message)
        self.assertIn(str(self.state_file), message)
        self.assertIn("expected a JSON object", message)

    def test_unreadable_state_fails_with_usage_error_not_traceback(self):
        # A directory named state.json exists but cannot be read as a file:
        # IsADirectoryError is an OSError, so this trips the read guard's
        # OSError arm without depending on file permissions (which root
        # ignores).
        self.state_file.mkdir()
        with self.assertRaises(SystemExit) as caught:
            trial.load_state(str(self.state_dir))
        message = str(caught.exception)
        self.assertIn("cannot load state", message)
        self.assertIn(str(self.state_file), message)


class RemovableImageTest(unittest.TestCase):
    def test_built_image_is_removed(self):
        state = {"image": "aegis-operator-trial:abcd1234", "built_image": True}
        self.assertEqual(trial.removable_image(state), "aegis-operator-trial:abcd1234")

    def test_operator_supplied_image_is_kept(self):
        state = {"image": "registry.example/aegis-waf:dev", "built_image": False}
        self.assertIsNone(trial.removable_image(state))

    def test_legacy_state_with_harness_prefix_is_removed(self):
        state = {"image": "aegis-operator-trial:ffee5678"}
        self.assertEqual(trial.removable_image(state), "aegis-operator-trial:ffee5678")

    def test_legacy_state_with_other_image_is_kept(self):
        state = {"image": "registry.example/aegis-waf:dev"}
        self.assertIsNone(trial.removable_image(state))

    def test_state_without_image_has_nothing_to_remove(self):
        self.assertIsNone(trial.removable_image({}))


class FalsePositiveRowTest(unittest.TestCase):
    """The trial waits for the documented false positive, not a retry or probe."""

    def test_skips_routing_retry_and_returns_the_sqli_block(self):
        rows = [
            {"id": 3, "path_class": "/search", "status": 421, "managed_signatures": {}},
            {"id": 2, "path_class": "/search", "status": 403,
             "managed_signatures": {"rule_ids": [942190, 949110]}},
        ]
        self.assertEqual(trial.false_positive_row(rows)["id"], 2)

    def test_skips_the_reflected_xss_probe(self):
        rows = [
            {"id": 4, "path_class": "/search", "status": 403,
             "managed_signatures": {"rule_ids": [941100, 941110, 949110]}},
            {"id": 3, "path_class": "/search", "status": 403,
             "managed_signatures": {"rule_ids": [942190, 949110]}},
        ]
        self.assertEqual(trial.false_positive_row(rows)["id"], 3)

    def test_returns_none_while_only_retry_rows_exist(self):
        rows = [{"id": 3, "path_class": "/search", "status": 421, "managed_signatures": {}}]
        self.assertIsNone(trial.false_positive_row(rows))


class CmdTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trial-selftest-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._image_env = os.environ.pop("AEGIS_TRIAL_IMAGE", None)
        if self._image_env is not None:
            self.addCleanup(os.environ.__setitem__, "AEGIS_TRIAL_IMAGE", self._image_env)

    def write_state(self, **fields):
        state_dir = Path(self.tmp) / "state"
        state_dir.mkdir()
        state = {"project": "aegis-operator-trial-abcd1234", "state_dir": str(state_dir)}
        state.update(fields)
        (state_dir / "state.json").write_text(json.dumps(state))
        return state_dir, argparse.Namespace(state_dir=str(state_dir))

    def test_failed_up_cleans_up_without_image(self):
        fake = FakeRun(fail_prefix=("docker", "build"))
        self.addCleanup(fake.restore)
        state_dir = Path(self.tmp) / "fresh" / "state"
        with self.assertRaises(RuntimeError):
            trial.cmd_up(argparse.Namespace(state_dir=str(state_dir)))
        self.assertFalse(state_dir.exists(), "failed up must remove the state directory")
        self.assertTrue(any(call.startswith("docker compose -p aegis-operator-trial-") for call in fake.flat()))
        self.assertFalse(any(" image rm " in call for call in fake.flat()),
                          "an image the harness did not finish building must not be removed")

    def test_down_removes_built_image(self):
        state_dir, args = self.write_state(image="aegis-operator-trial:abcd1234", built_image=True)
        fake = FakeRun()
        self.addCleanup(fake.restore)
        trial.cmd_down(args)
        self.assertIn("docker image rm aegis-operator-trial:abcd1234", fake.flat())
        self.assertTrue(any("docker compose -p aegis-operator-trial-abcd1234 down" in call for call in fake.flat()))
        self.assertFalse(state_dir.exists(), "down must remove the state directory")

    def test_down_keeps_operator_supplied_image(self):
        state_dir, args = self.write_state(image="registry.example/aegis-waf:dev", built_image=False)
        fake = FakeRun()
        self.addCleanup(fake.restore)
        trial.cmd_down(args)
        self.assertFalse(any(" image rm " in call for call in fake.flat()),
                          "an operator-supplied AEGIS_TRIAL_IMAGE must not be removed")
        self.assertTrue(any("docker compose -p aegis-operator-trial-abcd1234 down" in call for call in fake.flat()))
        self.assertFalse(state_dir.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
