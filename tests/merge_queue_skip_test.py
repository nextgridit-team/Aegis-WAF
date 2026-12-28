#!/usr/bin/env python3
"""Self-test for the merge-queue test skip in the image workflow (issue #711).

On a push to the default branch, build-image skips the PostgreSQL race
suite and the matrix suite only when a merge_group run of pr-integration.yml
for that exact commit passed them. The lookup step in image.yml is run here
against a local stand-in for the GitHub API, and the workflow wiring around it
is checked.
"""
import http.server
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = _ROOT / ".github" / "workflows"
IMAGE = WORKFLOWS / "image.yml"
PR_INTEGRATION = WORKFLOWS / "pr-integration.yml"
_MATRIX_SCRIPT = _ROOT / "tests" / "matrix_tests.py"
_MATRIX_SPEC = importlib.util.spec_from_file_location("matrix_tests", _MATRIX_SCRIPT)
assert _MATRIX_SPEC is not None and _MATRIX_SPEC.loader is not None
matrix_tests = importlib.util.module_from_spec(_MATRIX_SPEC)
_MATRIX_SPEC.loader.exec_module(matrix_tests)

COMMIT = "3a81e347794b75cea90c1fc153124a6c7663d220"
OTHER_COMMIT = "0323e91f967d5dd815c7ecb06409df266a839cdd"
WORKFLOW_PATH = ".github/workflows/pr-integration.yml"
INTEGRATION_SUITE = "PostgreSQL integration and race checks"
MATRICES_SUITE = "Complete matrix tests without race"
LOOKUP_STEP = "Look up the merge-queue run of this commit"
SUMMARY_STEP = "Record which test suites the merge queue already passed"
RUN_URL = "https://github.com/example/aegis/actions/runs/9001"
RUNS_PATH = "/repos/example/aegis/actions/workflows/pr-integration.yml/runs"
JOB_LINE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


def top_level(text: str, key: str) -> str:
    """Return the block of one top-level workflow key, without its key line."""
    collected: list[str] = []
    inside = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            if line.lstrip().startswith("#"):
                continue
            if inside:
                break
            inside = line.startswith(key + ":")
            continue
        if inside:
            collected.append(line)
    return "\n".join(collected)


def job_blocks(text: str) -> dict[str, str]:
    """Return every job under `jobs:` mapped to its block text."""
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    for line in top_level(text, "jobs").splitlines():
        match = JOB_LINE.match(line)
        if match:
            current = match.group(1)
            jobs[current] = []
            continue
        if current is not None:
            jobs[current].append(line)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


def job_if(block: str) -> str:
    """Return the job-level `if:` condition of one job block."""
    for line in block.splitlines():
        if line.startswith("    if:"):
            return line.split("if:", 1)[1].strip()
    return ""


def step_block(text: str, name: str) -> str:
    """Return the lines below one named step's `- name:` line."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            indent = len(line) - len(line.lstrip())
            collected: list[str] = []
            for follow in lines[index + 1:]:
                if follow.strip() and (len(follow) - len(follow.lstrip())) <= indent:
                    break
                collected.append(follow)
            return "\n".join(collected)
    raise AssertionError(f"workflow has no step named {name!r}")


def step_if(text: str, name: str) -> str:
    """Return the `if:` condition of one named step, or an empty string."""
    for line in step_block(text, name).splitlines():
        stripped = line.strip()
        if stripped.startswith("if: "):
            return stripped[len("if: "):]
    return ""


def step_script(text: str, name: str) -> str:
    """Return the dedented `run:` script body of one named workflow step."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == f"- name: {name}":
            return run_body(lines, index, len(line) - len(line.lstrip()))
    raise AssertionError(f"workflow has no step named {name!r}")


def step_run(text: str, name: str) -> str:
    """Return the run command of one named step, inline or block form."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != f"- name: {name}":
            continue
        indent = len(line) - len(line.lstrip())
        for follow in lines[index + 1:]:
            if follow.strip() and (len(follow) - len(follow.lstrip())) <= indent:
                break
            stripped = follow.strip()
            if not stripped.startswith("run:"):
                continue
            value = stripped[len("run:"):].strip()
            if value in ("|", "|-", ">"):
                return run_body(lines, index, indent)
            return value
        raise AssertionError(f"step {name!r} has no run command")
    raise AssertionError(f"workflow has no step named {name!r}")


def run_body(lines: list[str], index: int, indent: int) -> str:
    """Return the dedented `run: |` body that follows one step header."""
    body: list[str] = []
    run_indent: int | None = None
    for follow in lines[index + 1:]:
        if not follow.strip():
            if run_indent is not None:
                body.append("")
            continue
        current = len(follow) - len(follow.lstrip())
        if current <= indent:
            break
        if run_indent is None:
            if follow.strip() == "run: |":
                run_indent = current
            continue
        if current <= run_indent:
            break
        body.append(follow)
    return textwrap.dedent("\n".join(body))


def permission_pairs(block: str) -> list[tuple[str, str]]:
    """Return every `scope: access` pair in one job block's permissions."""
    pairs: list[tuple[str, str]] = []
    lines = block.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != "permissions:":
            continue
        base = len(line) - len(line.lstrip())
        for follow in lines[index + 1:]:
            if not follow.strip():
                continue
            if len(follow) - len(follow.lstrip()) <= base:
                break
            key, _, value = follow.strip().partition(":")
            pairs.append((key.strip(), value.strip()))
    return pairs


def run_entry(run_id: int = 9001, **overrides) -> dict:
    """Return one workflow run as the GitHub API reports it."""
    entry = {
        "id": run_id,
        "path": WORKFLOW_PATH,
        "event": "merge_group",
        "head_sha": COMMIT,
        "status": "completed",
        "conclusion": "success",
        "html_url": f"https://github.com/example/aegis/actions/runs/{run_id}",
    }
    entry.update(overrides)
    return entry


def job_entry(name: str, conclusion: str = "success", status: str = "completed") -> dict:
    """Return one job of a workflow run as the GitHub API reports it."""
    return {"name": name, "status": status, "conclusion": conclusion}


def runs_payload(*runs: dict, total_count: int | None = None) -> dict:
    """Return a workflow run list response."""
    return {
        "total_count": len(runs) if total_count is None else total_count,
        "workflow_runs": list(runs),
    }


def jobs_payload(*jobs: dict, total_count: int | None = None) -> dict:
    """Return a workflow run job list response."""
    return {
        "total_count": len(jobs) if total_count is None else total_count,
        "jobs": list(jobs),
    }


class FakeGitHub:
    """Answer the two API requests the lookup makes from configured routes."""

    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, object]] = {}
        self.requests: list[str] = []
        self.server: http.server.ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def route(self, path: str, status: int, body: object) -> None:
        """Serve one response for one request path, without its query string."""
        self.routes[path] = (status, body)

    def start(self) -> str:
        """Start the stand-in on a free loopback port and return its URL."""
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server names it
                fake.requests.append(self.path)
                status, body = fake.routes.get(
                    self.path.split("?", 1)[0], (404, {"message": "Not Found"})
                )
                if isinstance(body, (bytes, bytearray)):
                    data = bytes(body)
                elif isinstance(body, str):
                    data = body.encode("utf-8")
                else:
                    data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: object) -> None:
                """Keep the test output clean."""

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop(self) -> None:
        """Stop the stand-in and join its serving thread."""
        if self.server is None:
            return
        self.server.shutdown()
        self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)


class LookupStepTests(unittest.TestCase):
    """Run the lookup step with a stand-in API and fixed environment."""

    STEP = step_script(IMAGE.read_text(encoding="utf-8"), LOOKUP_STEP)

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix="aegis-merge-queue-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.runner_temp = self.root / "runner-temp"
        self.runner_temp.mkdir()
        self.api = FakeGitHub()
        self.addCleanup(self.api.stop)
        self.api_url = self.api.start()

    def serve(self, runs: dict, jobs: dict[int, dict]) -> None:
        """Answer the run list and the job list of each given run id."""
        self.api.route(RUNS_PATH, 200, runs)
        for run_id, payload in jobs.items():
            self.api.route(f"/repos/example/aegis/actions/runs/{run_id}/jobs", 200, payload)

    def lookup(self, **overrides: str) -> tuple[dict[str, str], subprocess.CompletedProcess]:
        """Run the lookup step and return its outputs and process result."""
        output = self.root / "github_output"
        output.write_text("", encoding="utf-8")
        environment = {
            "PATH": f"/usr/bin{os.pathsep}/bin",
            "HOME": str(self.root),
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_OUTPUT": str(output),
            "EVENT_NAME": "push",
            "REF": "refs/heads/main",
            "RELEASE_TAG": "",
            "REPOSITORY": "example/aegis",
            "COMMIT": COMMIT,
            "API_URL": self.api_url,
            "GH_TOKEN": "test-token",
        }
        environment.update(overrides)
        completed = subprocess.run(
            ["bash", "-c", self.STEP],
            cwd=str(self.root),
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
        outputs: dict[str, str] = {}
        for line in output.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            outputs[key] = value
        self.assertEqual(
            set(outputs), {"integration", "matrices", "integration-run", "matrices-run"}
        )
        return outputs, completed

    def assertRunsAgain(self, outputs: dict[str, str], suite: str) -> None:
        self.assertEqual(outputs[suite], "run", outputs)
        self.assertEqual(outputs[f"{suite}-run"], "", outputs)

    def test_both_suites_passed_in_the_merge_queue(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertEqual(outputs["integration"], "passed")
        self.assertEqual(outputs["matrices"], "passed")
        self.assertEqual(outputs["integration-run"], RUN_URL)
        self.assertEqual(outputs["matrices-run"], RUN_URL)
        self.assertEqual(len(self.api.requests), 2)
        self.assertEqual(self.api.requests[0].split("?")[0], RUNS_PATH)
        self.assertIn("event=merge_group", self.api.requests[0])
        self.assertIn(f"head_sha={COMMIT}", self.api.requests[0])

    def test_a_failed_job_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {
                9001: jobs_payload(
                    job_entry(INTEGRATION_SUITE, "failure"),
                    job_entry(MATRICES_SUITE, "failure"),
                )
            },
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_each_suite_is_decided_on_its_own(self) -> None:
        cases = (
            ("success", "failure", "passed", "run"),
            ("failure", "success", "run", "passed"),
            ("success", "skipped", "passed", "run"),
        )
        for integration, matrices, integration_answer, matrices_answer in cases:
            with self.subTest(integration=integration, matrices=matrices):
                self.serve(
                    runs_payload(run_entry()),
                    {
                        9001: jobs_payload(
                            job_entry(INTEGRATION_SUITE, integration),
                            job_entry(MATRICES_SUITE, matrices),
                        )
                    },
                )
                outputs, _ = self.lookup()
                self.assertEqual(outputs["integration"], integration_answer)
                self.assertEqual(outputs["matrices"], matrices_answer)
                self.assertEqual(
                    outputs["integration-run"], RUN_URL if integration_answer == "passed" else ""
                )
                self.assertEqual(
                    outputs["matrices-run"], RUN_URL if matrices_answer == "passed" else ""
                )

    def test_a_skipped_job_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {
                9001: jobs_payload(
                    job_entry(INTEGRATION_SUITE, "skipped"),
                    job_entry(MATRICES_SUITE, "skipped"),
                )
            },
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_a_cancelled_job_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {
                9001: jobs_payload(
                    job_entry(INTEGRATION_SUITE, "cancelled"),
                    job_entry(MATRICES_SUITE, "cancelled"),
                )
            },
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_a_missing_run_runs_again(self) -> None:
        self.serve(runs_payload(), {})
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")
        self.assertEqual(len(self.api.requests), 1)

    def test_a_missing_job_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertEqual(outputs["integration"], "passed")
        self.assertRunsAgain(outputs, "matrices")

    def test_an_unfinished_job_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {
                9001: jobs_payload(
                    job_entry(INTEGRATION_SUITE, None, status="in_progress"),
                    job_entry(MATRICES_SUITE, None, status="queued"),
                )
            },
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_an_unfinished_run_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry(status="in_progress", conclusion=None)),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")
        self.assertEqual(len(self.api.requests), 1, "an unfinished run is never inspected")

    def test_another_commit_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry(head_sha=OTHER_COMMIT)),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")
        self.assertEqual(len(self.api.requests), 1)

    def test_another_event_runs_again(self) -> None:
        for event in ("pull_request", "push", "workflow_dispatch"):
            with self.subTest(event=event):
                self.serve(
                    runs_payload(run_entry(event=event)),
                    {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
                )
                outputs, _ = self.lookup()
                self.assertRunsAgain(outputs, "integration")
                self.assertRunsAgain(outputs, "matrices")

    def test_another_workflow_runs_again(self) -> None:
        for path in (".github/workflows/image.yml", ".github/workflows/other.yml"):
            with self.subTest(path=path):
                self.serve(
                    runs_payload(run_entry(path=path)),
                    {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
                )
                outputs, _ = self.lookup()
                self.assertRunsAgain(outputs, "integration")
                self.assertRunsAgain(outputs, "matrices")

    def test_a_previous_passing_run_of_the_same_commit_still_counts(self) -> None:
        self.serve(
            runs_payload(
                run_entry(9002, status="completed", conclusion="cancelled"),
                run_entry(9001),
            ),
            {
                9002: jobs_payload(
                    job_entry(INTEGRATION_SUITE, "cancelled"),
                    job_entry(MATRICES_SUITE, "cancelled"),
                ),
                9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE)),
            },
        )
        outputs, _ = self.lookup()
        self.assertEqual(outputs["integration"], "passed")
        self.assertEqual(outputs["matrices"], "passed")
        self.assertEqual(outputs["integration-run"], RUN_URL)

    def test_an_incomplete_run_list_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry(), total_count=2),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_an_incomplete_job_list_runs_again(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {
                9001: jobs_payload(
                    job_entry(INTEGRATION_SUITE),
                    job_entry(MATRICES_SUITE),
                    total_count=3,
                )
            },
        )
        outputs, _ = self.lookup()
        self.assertRunsAgain(outputs, "integration")
        self.assertRunsAgain(outputs, "matrices")

    def test_unreadable_answers_run_the_tests(self) -> None:
        cases = (
            ("server error", {"route": (500, {"message": "boom"})}),
            ("malformed body", {"route": (200, "not json at all")}),
            ("missing total count", {"route": (200, {"workflow_runs": [run_entry()]})}),
            ("non-object body", {"route": (200, ["workflow_runs"])}),
            ("unreachable API", {"api_url": "http://127.0.0.1:1"}),
        )
        for label, case in cases:
            with self.subTest(case=label):
                if "route" in case:
                    status, body = case["route"]
                    self.api.route(RUNS_PATH, status, body)
                outputs, completed = self.lookup(
                    API_URL=case.get("api_url", self.api_url)
                )
                self.assertRunsAgain(outputs, "integration")
                self.assertRunsAgain(outputs, "matrices")
                self.assertIn("::warning::", completed.stdout)

    def test_unexpected_identity_runs_the_tests(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        for overrides in (
            {"COMMIT": "HEAD"},
            {"REPOSITORY": "example/aegis/../../other"},
            {"API_URL": "file:///etc/passwd"},
        ):
            with self.subTest(overrides=overrides):
                outputs, completed = self.lookup(**overrides)
                self.assertRunsAgain(outputs, "integration")
                self.assertRunsAgain(outputs, "matrices")
                self.assertIn("::warning::", completed.stdout)
        self.assertEqual(self.api.requests, [], "an unexpected identity is refused before any request")

    def test_a_suspicious_run_url_falls_back_to_the_run_id(self) -> None:
        url = "https://github.com/example/aegis/actions/runs/9001\nmatrices=passed"
        self.serve(
            runs_payload(run_entry(html_url=url)),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        outputs, _ = self.lookup()
        self.assertEqual(outputs["integration"], "passed")
        self.assertEqual(outputs["integration-run"], "run 9001")
        self.assertEqual(outputs["matrices-run"], "run 9001")

    def test_release_nightly_manual_and_other_runs_keep_every_check(self) -> None:
        self.serve(
            runs_payload(run_entry()),
            {9001: jobs_payload(job_entry(INTEGRATION_SUITE), job_entry(MATRICES_SUITE))},
        )
        cases = (
            (
                "release (workflow_call)",
                {
                    "EVENT_NAME": "workflow_call",
                    "REF": "refs/tags/v1.0.0-rc1",
                    "RELEASE_TAG": "v1.0.0-rc1",
                },
            ),
            (
                "release tag push",
                {
                    "EVENT_NAME": "push",
                    "REF": "refs/tags/v1.0.0-rc1",
                    "RELEASE_TAG": "v1.0.0-rc1",
                },
            ),
            (
                "push to main with a release tag",
                {
                    "EVENT_NAME": "push",
                    "REF": "refs/heads/main",
                    "RELEASE_TAG": "v1.0.0",
                },
            ),
            ("nightly build", {"EVENT_NAME": "schedule"}),
            ("manual run", {"EVENT_NAME": "workflow_dispatch"}),
            (
                "pull request",
                {"EVENT_NAME": "pull_request", "REF": "refs/pull/1/merge"},
            ),
            (
                "merge queue",
                {
                    "EVENT_NAME": "merge_group",
                    "REF": "refs/heads/gh-readonly-queue/main/pr-1",
                },
            ),
        )
        for label, case in cases:
            with self.subTest(case=label):
                outputs, _ = self.lookup(**case)
                self.assertRunsAgain(outputs, "integration")
                self.assertRunsAgain(outputs, "matrices")
                self.assertEqual(self.api.requests, [], "no merge-queue lookup is needed")


class SummaryStepTests(unittest.TestCase):
    """The run summary records, for each suite, whether it ran or was reused."""

    STEP = step_script(IMAGE.read_text(encoding="utf-8"), SUMMARY_STEP)

    def summary(self, **overrides: str) -> list[str]:
        """Run the summary step and return the lines it appended."""
        with tempfile.TemporaryDirectory(prefix="aegis-merge-queue-summary-") as temp:
            path = Path(temp) / "summary.md"
            path.write_text("", encoding="utf-8")
            environment = {
                "PATH": f"/usr/bin{os.pathsep}/bin",
                "HOME": temp,
                "GITHUB_STEP_SUMMARY": str(path),
                "INTEGRATION": "run",
                "INTEGRATION_RUN": "",
                "MATRICES": "run",
                "MATRICES_RUN": "",
            }
            environment.update(overrides)
            completed = subprocess.run(
                ["bash", "-c", self.STEP],
                cwd=temp,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            return path.read_text(encoding="utf-8").splitlines()

    def test_passed_suites_name_the_merge_queue_run(self) -> None:
        lines = self.summary(
            INTEGRATION="passed", INTEGRATION_RUN=RUN_URL, MATRICES="passed", MATRICES_RUN=RUN_URL
        )
        self.assertIn(
            f"- {INTEGRATION_SUITE}: skipped, already passed for this commit in the merge queue ({RUN_URL})",
            lines,
        )
        self.assertIn(
            f"- {MATRICES_SUITE}: skipped, already passed for this commit in the merge queue ({RUN_URL})",
            lines,
        )

    def test_ran_suites_are_recorded_as_ran(self) -> None:
        lines = self.summary()
        self.assertIn(f"- {INTEGRATION_SUITE}: ran in this build", lines)
        self.assertIn(f"- {MATRICES_SUITE}: ran in this build", lines)

    def test_each_suite_is_recorded_on_its_own(self) -> None:
        lines = self.summary(
            INTEGRATION="passed", INTEGRATION_RUN=RUN_URL, MATRICES="run", MATRICES_RUN=""
        )
        self.assertIn(
            f"- {INTEGRATION_SUITE}: skipped, already passed for this commit in the merge queue ({RUN_URL})",
            lines,
        )
        self.assertIn(f"- {MATRICES_SUITE}: ran in this build", lines)


class WorkflowWiringTests(unittest.TestCase):
    """image.yml keeps the lookup isolated and gates only the two suites."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.image = IMAGE.read_text(encoding="utf-8")
        cls.jobs = job_blocks(cls.image)
        cls.build = cls.jobs["build-image"]
        cls.lookup = cls.jobs["merge-queue-passed"]

    def test_lookup_job_has_only_actions_read_and_checks_nothing_out(self) -> None:
        block = self.lookup
        self.assertEqual(permission_pairs(block), [("actions", "read")])
        self.assertNotIn("actions/checkout", block)
        self.assertIn("timeout-minutes: 5", block)
        self.assertIn(
            "continue-on-error: true",
            step_block(block, LOOKUP_STEP),
            "a failed lookup step must not skip build-image; its empty outputs run the suites",
        )

    def test_lookup_runs_whenever_build_image_could(self) -> None:
        self.assertEqual(
            job_if(self.lookup),
            job_if(self.build),
            "a skipped lookup job would skip build-image; the two conditions must match",
        )

    def test_build_image_needs_the_lookup(self) -> None:
        needs = [
            line.strip()
            for line in self.build.splitlines()
            if line.strip().startswith("needs:")
        ]
        self.assertEqual(
            needs,
            [
                "needs: [main-security-regressions, main-community-rules, main-browser-suites, merge-queue-passed]"
            ],
        )

    def test_suites_skip_only_on_the_passed_answer(self) -> None:
        self.assertEqual(
            step_if(self.build, INTEGRATION_SUITE),
            "${{ steps.rebuild.outputs.build == 'true' && needs.merge-queue-passed.outputs.integration != 'passed' }}",
        )
        self.assertEqual(
            step_if(self.build, MATRICES_SUITE),
            "${{ steps.rebuild.outputs.build == 'true' && needs.merge-queue-passed.outputs.matrices != 'passed' }}",
        )

    def test_the_suite_commands_and_other_steps_stay_as_they_were(self) -> None:
        self.assertEqual(
            step_run(self.build, INTEGRATION_SUITE), "go test -race -count=1 -timeout=45m ./..."
        )
        self.assertEqual(
            step_run(self.build, MATRICES_SUITE), "python3 tests/matrix_tests.py run"
        )
        unchanged = (
            "Formatting and static checks",
            "Check and build dashboard",
            "Verify exact runtime image before publishing",
            "Request smuggling and parser-differential harness",
        )
        for name in unchanged:
            with self.subTest(step=name):
                self.assertEqual(
                    step_if(self.build, name), "${{ steps.rebuild.outputs.build == 'true' }}"
                )
        publish = self.jobs["publish"]
        self.assertEqual(step_if(publish, "Publish the immutable build tag and this build's moving tag"), "")
        self.assertNotIn("merge-queue-passed", publish)

    def test_the_lookup_answers_flow_to_build_image(self) -> None:
        lookup = self.lookup
        for key in ("integration", "integration-run", "matrices", "matrices-run"):
            with self.subTest(output=key):
                self.assertIn(f"      {key}: ${{{{ steps.lookup.outputs.{key} }}}}", lookup)
        summary = step_block(self.build, SUMMARY_STEP)
        for key in ("integration", "integration-run", "matrices", "matrices-run"):
            with self.subTest(env=key):
                self.assertIn(
                    f"${{{{ needs.merge-queue-passed.outputs.{key} }}}}", summary
                )
        self.assertEqual(
            step_if(self.build, SUMMARY_STEP), "${{ steps.rebuild.outputs.build == 'true' }}"
        )

    def test_callers_of_image_grant_actions_read(self) -> None:
        callers = []
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for name, block in job_blocks(path.read_text(encoding="utf-8")).items():
                if "uses: ./.github/workflows/image.yml" in block:
                    callers.append((path.name, name, block))
        self.assertTrue(callers, "the release workflow calls image.yml")
        for workflow, job, block in callers:
            with self.subTest(workflow=workflow, job=job):
                self.assertIn(
                    ("actions", "read"),
                    permission_pairs(block),
                    "a called workflow cannot request a permission the caller did not grant",
                )

    def test_the_lookup_reads_the_integration_workflow_jobs(self) -> None:
        script = step_script(self.lookup, LOOKUP_STEP)
        self.assertIn(f'WORKFLOW_PATH = "{WORKFLOW_PATH}"', script)
        self.assertIn(f'"{INTEGRATION_SUITE}"', script)
        self.assertIn(f'"{MATRICES_SUITE}"', script)
        text = PR_INTEGRATION.read_text(encoding="utf-8")
        triggers = top_level(text, "on")
        for trigger in ("pull_request:", "merge_group:"):
            with self.subTest(trigger=trigger):
                self.assertIn(trigger, triggers)
        jobs = job_blocks(text)
        self.assertIn(f"    name: {INTEGRATION_SUITE}", jobs["integration"])
        self.assertIn(f"    name: {MATRICES_SUITE}", jobs["matrices"])


class MatrixPartsWorkflowTests(unittest.TestCase):
    """The matrix tests run in side-by-side parts under one final required check."""

    GUARD_STEP = "Confirm every matrix test part passed"

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = PR_INTEGRATION.read_text(encoding="utf-8")
        cls.jobs = job_blocks(cls.text)
        cls.parts = len(matrix_tests.MATRIX_PARTS)
        cls.part_jobs = [f"matrix-part-{number}" for number in range(1, cls.parts + 1)]

    def test_one_job_runs_each_declared_part_once(self) -> None:
        scheduled = sorted(name for name in self.jobs if name.startswith("matrix-part-"))
        self.assertEqual(scheduled, sorted(self.part_jobs))
        covered = set()
        for number, job_id in enumerate(self.part_jobs, start=1):
            with self.subTest(job=job_id):
                command = step_run(
                    self.jobs[job_id], f"Run matrix test part {number} without race"
                )
                self.assertEqual(
                    command, f"python3 tests/matrix_tests.py run --part {number}"
                )
                covered.add(number)
        self.assertEqual(covered, set(range(1, self.parts + 1)))

    def test_parts_are_gated_checkout_the_repository_and_keep_a_shorter_test_timeout(self) -> None:
        for job_id in self.part_jobs:
            with self.subTest(job=job_id):
                block = self.jobs[job_id]
                self.assertEqual(
                    job_if(block),
                    "${{ always() && needs.scope.outputs.documentation-only != 'true' }}",
                )
                needs = [
                    line.strip()
                    for line in block.splitlines()
                    if line.strip().startswith("needs:")
                ]
                self.assertEqual(needs, ["needs: scope"])
                self.assertIn("actions/checkout@", block)
                self.assertIn("persist-credentials: false", block)
                self.assertIn("actions/setup-go@", block)
                self.assertIn("go-version-file: go.mod", block)
                self.assertNotIn("permissions:", block)
                limits = [
                    int(line.split(":", 1)[1].strip())
                    for line in block.splitlines()
                    if line.strip().startswith("timeout-minutes:")
                ]
                self.assertEqual(len(limits), 1, block)
                self.assertLess(
                    matrix_tests.PART_TIMEOUT_MINUTES,
                    limits[0],
                    "the Go timeout must be shorter than the job limit",
                )

    def test_final_required_check_waits_for_every_part_and_adds_no_permission(self) -> None:
        block = self.jobs["matrices"]
        self.assertIn(f"    name: {MATRICES_SUITE}", block)
        needs = [
            line.strip()
            for line in block.splitlines()
            if line.strip().startswith("needs:")
        ]
        self.assertEqual(needs, [f"needs: [scope, {', '.join(self.part_jobs)}]"])
        self.assertEqual(
            job_if(block),
            "${{ always() && needs.scope.outputs.documentation-only != 'true' }}",
        )
        self.assertNotIn("continue-on-error", block)
        self.assertIn("timeout-minutes: 5", block)
        self.assertEqual(top_level(self.text, "permissions").strip(), "contents: read")
        for job_id, job_block in self.jobs.items():
            with self.subTest(job=job_id):
                self.assertNotIn("permissions:", job_block)

    def test_final_check_reads_every_part_result(self) -> None:
        step = step_block(self.jobs["matrices"], self.GUARD_STEP)
        for number, job_id in enumerate(self.part_jobs, start=1):
            with self.subTest(part=number):
                self.assertIn(
                    f"PART_{number}_RESULT: ${{{{ needs.{job_id}.result }}}}", step
                )

    def guard_environment(self, **overrides: str) -> dict[str, str]:
        environment = {
            "PATH": f"/usr/bin{os.pathsep}/bin",
            "HOME": tempfile.gettempdir(),
        }
        for number in range(1, self.parts + 1):
            environment[f"PART_{number}_RESULT"] = "success"
        environment.update(overrides)
        return environment

    def run_guard(self, **overrides: str) -> subprocess.CompletedProcess:
        script = step_script(self.jobs["matrices"], self.GUARD_STEP)
        return subprocess.run(
            ["bash", "-c", script],
            env=self.guard_environment(**overrides),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_final_check_passes_only_when_every_part_succeeded(self) -> None:
        completed = self.run_guard()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_final_check_fails_when_a_part_failed_was_skipped_or_was_cancelled(self) -> None:
        for number in range(1, self.parts + 1):
            for result in ("failure", "skipped", "cancelled", "missing"):
                value = "" if result == "missing" else result
                with self.subTest(part=number, result=result):
                    completed = self.run_guard(**{f"PART_{number}_RESULT": value})
                    output = completed.stdout + completed.stderr
                    self.assertNotEqual(completed.returncode, 0, output)
                    self.assertEqual(output.count("::error::"), 1, output)
                    self.assertIn(f"part {number}", output)


if __name__ == "__main__":
    unittest.main()
