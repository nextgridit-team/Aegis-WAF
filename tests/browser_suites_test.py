#!/usr/bin/env python3
"""Self-test for the self-registering browser suite runner."""
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tests" / "browser_suites.py"
_SPEC = importlib.util.spec_from_file_location("browser_suites", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
browser_suites = importlib.util.module_from_spec(_SPEC)
sys.modules["browser_suites"] = browser_suites
_SPEC.loader.exec_module(browser_suites)
NODE = shutil.which("node")
STUB_FIXTURE = """module.exports = {
  async openFixture() {
    return { state: {}, async close() {} };
  },
};
"""

OLD_SUITES = {
    "onboarding",
    "renewal",
    "feeds",
    "policies",
    "capacity",
    "help",
    "upstreams",
    "logging",
    "alerts",
    "applications",
    "exceptions",
    "dashboard-banner",
    "endpoint-costs",
    "application-access",
    "investigation",
    "saved-searches",
    "traffic-page",
    "sidebar-routes",
    "proposals",
    "spacing",
    "local-flow",
}


def write(path: Path, text: str) -> None:
    """Write one test fixture file, creating its parent directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class DiscoveryTests(unittest.TestCase):
    """Discovery finds suites by convention or header and refuses lookalikes."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.tests = self.root / "tests"
        self.tests.mkdir()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_ui_files_are_discovered_in_sorted_name_order(self) -> None:
        write(self.tests / "zeta-ui.cjs", "/* aegis-browser-suite: {\"name\": \"middle\"} */\n")
        write(self.tests / "alpha-ui.cjs", "// plain suite\n")
        suites, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(problems, [])
        self.assertEqual([suite.name for suite in suites], ["alpha", "middle"])

    def test_header_registers_a_non_ui_suite_and_its_needs(self) -> None:
        write(
            self.tests / "certificate-onboarding.cjs",
            '/* aegis-browser-suite: {"name": "onboarding", "needs": {"port": true}} */\n',
        )
        suites, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(problems, [])
        self.assertEqual([suite.name for suite in suites], ["onboarding"])
        self.assertEqual(suites[0].needs, {"port": True})

    def test_playwright_tool_with_skip_header_is_not_a_suite(self) -> None:
        write(
            self.tests / "manual.cjs",
            '/* aegis-browser-suite: {"skip": "manual tool"} */\n'
            'const { chromium } = require("playwright");\n',
        )
        write(self.tests / "real-ui.cjs", "// suite\n")
        suites, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(problems, [])
        self.assertEqual([suite.name for suite in suites], ["real"])

    def test_unmarked_playwright_file_fails_discovery(self) -> None:
        write(self.tests / "real-ui.cjs", "// suite\n")
        write(self.tests / "forgotten.cjs", 'require("playwright");\n')
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(len(problems), 1)
        self.assertIn("forgotten.cjs", problems[0])
        self.assertIn("Playwright", problems[0])

    def test_ui_suite_cannot_skip_itself(self) -> None:
        write(self.tests / "lost-ui.cjs", '/* aegis-browser-suite: {"skip": "not today"} */\n')
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertTrue(any("cannot declare skip" in problem for problem in problems))

    def test_zero_suites_is_a_failure(self) -> None:
        write(self.tests / "helper.cjs", "module.exports = {};\n")
        suites, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(suites, [])
        self.assertTrue(any("no browser suites found" in problem for problem in problems))

    def test_duplicate_names_are_refused(self) -> None:
        write(self.tests / "one-ui.cjs", '/* aegis-browser-suite: {"name": "same"} */\n')
        write(self.tests / "two-ui.cjs", '/* aegis-browser-suite: {"name": "same"} */\n')
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertTrue(any("duplicate browser suite name" in problem for problem in problems))

    def test_malformed_metadata_is_refused(self) -> None:
        write(self.tests / "bad-ui.cjs", "/* aegis-browser-suite: {bad json} */\n")
        write(self.tests / "needs-ui.cjs", '/* aegis-browser-suite: {"needs": "port"} */\n')
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertTrue(any("invalid JSON" in problem for problem in problems))
        self.assertTrue(any("needs must be a JSON object" in problem for problem in problems))

    def test_folder_suite_uses_descriptor_and_entry(self) -> None:
        write(
            self.tests / "folder-ui" / "suite.json",
            json.dumps({"name": "folder-suite", "needs": {"port": True}}),
        )
        write(self.tests / "folder-ui" / "suite.cjs", "// folder suite\n")
        suites, problems = browser_suites.discover_suites(self.tests)
        self.assertEqual(problems, [])
        self.assertEqual([suite.name for suite in suites], ["folder-suite"])
        self.assertEqual(suites[0].path.name, "suite.cjs")

    def test_folder_entry_escaping_the_folder_is_refused(self) -> None:
        write(self.tests / "folder-ui" / "suite.json", json.dumps({"entry": "../other.cjs"}))
        write(self.tests / "other.cjs", "// outside entry\n")
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertTrue(any("escapes the suite folder" in problem for problem in problems))

    def test_folder_suite_without_entry_is_refused(self) -> None:
        (self.tests / "empty-ui").mkdir()
        _, problems = browser_suites.discover_suites(self.tests)
        self.assertTrue(any("has no suite.cjs entry" in problem for problem in problems))


class NeedsTests(unittest.TestCase):
    """A suite states its own port or fixture in its header."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.tests = self.root / "tests"
        self.tests.mkdir()
        self.suite = browser_suites.Suite("demo", self.tests / "demo-ui.cjs", self.tests)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_port_need_allocates_a_free_port(self) -> None:
        suite = browser_suites.Suite(
            "demo", self.suite.path, self.tests, needs={"port": True}
        )
        env, problems = browser_suites.suite_environment(suite, self.root)
        self.assertEqual(problems, [])
        self.assertTrue(1 <= int(env["BROWSER_SUITE_PORT"]) <= 65535)
        self.assertEqual(json.loads(env["BROWSER_SUITE_NEEDS"]), {"port": True})

    def test_fixed_port_and_fixture_path_are_exported(self) -> None:
        fixture = self.root / "fixtures" / "sample.txt"
        write(fixture, "fixture\n")
        suite = browser_suites.Suite(
            "demo",
            self.suite.path,
            self.tests,
            needs={"port": 8123, "fixture": "fixtures/sample.txt"},
        )
        env, problems = browser_suites.suite_environment(suite, self.root)
        self.assertEqual(problems, [])
        self.assertEqual(env["BROWSER_SUITE_PORT"], "8123")
        self.assertEqual(env["BROWSER_SUITE_FIXTURE"], str(fixture.resolve()))

    def test_missing_or_escaping_fixture_is_refused(self) -> None:
        suite = browser_suites.Suite(
            "demo",
            self.suite.path,
            self.tests,
            needs={"port": 0, "fixture": ["missing.txt", "../outside.txt"]},
        )
        _, problems = browser_suites.suite_environment(suite, self.root)
        text = "\n".join(problems)
        self.assertIn("needs.port", text)
        self.assertIn("escapes the repository", text)
        self.assertIn("not found", text)


class RunTests(unittest.TestCase):
    """The runner keeps the fixed order, stops on failure and refuses zero."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.tests = self.root / "tests"
        self.tests.mkdir()
        self.suites = [
            browser_suites.Suite(name, self.tests / f"{name}-ui.cjs", self.tests)
            for name in ("alpha", "beta")
        ]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_run_passes_environment_and_timeout(self) -> None:
        result = mock.Mock(returncode=0)
        with mock.patch.object(browser_suites.subprocess, "run", return_value=result) as run:
            with redirect_stdout(io.StringIO()):
                status = browser_suites.run_suites(self.suites[:1], self.root, [])
        self.assertEqual(status, 0)
        command = run.call_args.args[0]
        self.assertEqual(command[0], "node")
        self.assertEqual(run.call_args.kwargs["timeout"], 600)
        self.assertEqual(run.call_args.kwargs["env"]["BROWSER_SUITE_NAME"], "alpha")

    def test_first_failure_stops_the_run(self) -> None:
        failed = mock.Mock(returncode=3)
        with mock.patch.object(
            browser_suites.subprocess, "run", side_effect=[failed, mock.Mock(returncode=0)]
        ) as run:
            with redirect_stdout(io.StringIO()):
                status = browser_suites.run_suites(self.suites, self.root, [])
        self.assertEqual(status, 3)
        self.assertEqual(run.call_count, 1)

    def test_zero_matches_and_unknown_names_fail(self) -> None:
        with redirect_stderr(io.StringIO()):
            self.assertEqual(browser_suites.run_suites([], self.root, []), 1)
            self.assertEqual(browser_suites.run_suites(self.suites, self.root, ["missing"]), 1)

    def test_suite_timeout_is_a_failure(self) -> None:
        with mock.patch.object(
            browser_suites.subprocess,
            "run",
            side_effect=browser_suites.subprocess.TimeoutExpired("node", 600),
        ):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = browser_suites.run_suite(self.suites[0], self.root)
        self.assertEqual(status, 1)


def stage_suite(root: Path, folder_name: str, features: dict[str, str]) -> Path:
    """Copy one suite loader beside a stub fixture and the given feature files."""
    folder = root / folder_name
    features_dir = folder / "features"
    features_dir.mkdir(parents=True)
    shutil.copy(_ROOT / "tests" / folder_name / "suite.cjs", folder / "suite.cjs")
    write(folder / "fixture.cjs", STUB_FIXTURE)
    for name, text in features.items():
        write(features_dir / name, text)
    return folder / "suite.cjs"


def run_suite(path: Path) -> subprocess.CompletedProcess:
    """Run one staged suite loader with node and return its result."""
    return subprocess.run(
        [str(NODE), str(path)],
        cwd=path.parent,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class FeatureLoaderTests(unittest.TestCase):
    """Each split suite loader refuses bad feature folders and runs good ones."""

    SUITE_FOLDERS = ("policy-editor-ui", "investigation-ui")

    def setUp(self) -> None:
        if NODE is None:
            self.skipTest("node is not available")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unexpected_feature_entry_is_refused(self) -> None:
        for folder_name in self.SUITE_FOLDERS:
            with self.subTest(suite=folder_name):
                suite = stage_suite(
                    self.root,
                    folder_name,
                    {"010-good.cjs": "module.exports = async () => {};\n", "notes.txt": "x\n"},
                )
                result = run_suite(suite)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(
                    f"unexpected file in {folder_name}/features: notes.txt", result.stderr
                )

    def test_empty_features_folder_is_refused(self) -> None:
        for folder_name in self.SUITE_FOLDERS:
            with self.subTest(suite=folder_name):
                suite = stage_suite(self.root, folder_name, {})
                result = run_suite(suite)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"no {folder_name} feature files found", result.stderr)

    def test_non_function_feature_export_is_refused(self) -> None:
        for folder_name in self.SUITE_FOLDERS:
            with self.subTest(suite=folder_name):
                suite = stage_suite(
                    self.root,
                    folder_name,
                    {"010-bad.cjs": "module.exports = { notAFunction: true };\n"},
                )
                result = run_suite(suite)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("010-bad.cjs must export a function", result.stderr)

    def test_valid_feature_runs_and_prints_the_suite_pass(self) -> None:
        for folder_name in self.SUITE_FOLDERS:
            with self.subTest(suite=folder_name):
                suite = stage_suite(
                    self.root,
                    folder_name,
                    {
                        "010-good.cjs": (
                            'module.exports = async () => { console.log("feature ran"); };\n'
                        )
                    },
                )
                result = run_suite(suite)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("feature ran", result.stdout)
                self.assertIn("PASS", result.stdout)


class RepositoryWiringTests(unittest.TestCase):
    """The repository uses the runner without a shared suite list."""

    def test_repository_discovers_every_previous_suite(self) -> None:
        suites, problems = browser_suites.discover_suites(_ROOT / "tests")
        self.assertEqual(problems, [])
        names = [suite.name for suite in suites]
        self.assertEqual(names, sorted(names))
        self.assertLessEqual(OLD_SUITES, set(names))

    def test_workflow_calls_the_runner_without_a_suite_list(self) -> None:
        text = (_ROOT / ".github" / "workflows" / "browser-suites.yml").read_text(encoding="utf-8")
        self.assertIn("python3 tests/browser_suites.py run", text)
        self.assertNotIn("for suite in", text)
        self.assertNotIn("npm --prefix tests run \"test:", text)
        self.assertIn("  browser-suites:", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("- name: Fixture suites over the built dashboard bundle", text)

    def test_package_json_has_no_per_suite_script_list(self) -> None:
        package = json.loads((_ROOT / "tests" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(set(package["scripts"]), {"test", "test:suites", "screenshots"})
        self.assertIn("browser_suites.py run", package["scripts"]["test:suites"])

    def test_development_doc_says_how_to_add_a_suite(self) -> None:
        text = (_ROOT / "docs" / "development.md").read_text(encoding="utf-8")
        paragraph = next(
            line for line in text.splitlines() if line.startswith("To add a browser suite,")
        )
        self.assertIn("tests/<name>-ui.cjs", paragraph)
        self.assertIn("aegis-browser-suite", paragraph)
        self.assertIn("python3 tests/browser_suites.py run", paragraph)


if __name__ == "__main__":
    unittest.main(verbosity=2)
