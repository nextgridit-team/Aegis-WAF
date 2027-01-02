#!/usr/bin/env python3
"""Self-test for scripts/publish-helm-chart.py with stand-in helm and cosign."""
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "publish-helm-chart.py"
CHART_FILES = {
    "Chart.yaml": "apiVersion: v2\nname: aegis-waf\nversion: 0.1.0\n",
    "values.yaml": "image:\n  tag: latest\n",
    "templates/deployment.yaml": "kind: Deployment\n",
}
HELM_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
case "$1" in
  pull)
    mode="${STUB_PULL_MODE:-absent}"
    case "$mode" in
      absent)
        echo "Error: chart \"aegis-waf\" version \"0.1.0\" not found" >&2
        exit 1
        ;;
      error)
        echo "Error: unauthorized: authentication required" >&2
        exit 1
        ;;
      same)
        destination=""
        previous=""
        for arg in "$@"; do
          if [ "$previous" = "--destination" ]; then destination="$arg"; fi
          previous="$arg"
        done
        mkdir -p "$destination"
        cp "$STUB_EXISTING_ARCHIVE" "$destination/aegis-waf-0.1.0.tgz"
        exit 0
        ;;
    esac
    ;;
  package)
    destination=""
    previous=""
    for arg in "$@"; do
      if [ "$previous" = "--destination" ]; then destination="$arg"; fi
      previous="$arg"
    done
    mkdir -p "$destination"
    printf 'chart archive\n' > "$destination/aegis-waf-0.1.0.tgz"
    exit 0
    ;;
  push)
    if [ "${STUB_PUSH_NO_DIGEST:-}" = "1" ]; then
      echo "Pushed: ghcr.io/nextgridit-team/aegis-waf-chart/aegis-waf:0.1.0"
      exit 0
    fi
    echo "Pushed: ghcr.io/nextgridit-team/aegis-waf-chart/aegis-waf:0.1.0"
    echo "Digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    exit 0
    ;;
esac
exit 0
"""
COSIGN_STUB = r"""#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
if [ "$1" = "sign" ] && [ "${STUB_SIGN_FAIL:-}" = "1" ]; then
  echo "signing failed" >&2
  exit 1
fi
exit 0
"""


def write_chart(root: Path, files=None):
    for relative, content in (files or CHART_FILES).items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def make_archive(destination: Path, files=None):
    with tarfile.open(destination, "w:gz") as bundle:
        for relative, content in (files or CHART_FILES).items():
            payload = content.encode("utf-8")
            info = tarfile.TarInfo("aegis-waf/" + relative)
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))


class PublishChartTest(unittest.TestCase):
    """The publish script packages, pushes and signs a chart safely."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-publish-chart-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.chart = self.root / "chart"
        write_chart(self.chart)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.log"
        for name, content in (("helm", HELM_STUB), ("cosign", COSIGN_STUB)):
            path = self.bin / name
            path.write_text(content, encoding="utf-8")
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.archive = self.root / "existing.tgz"
        make_archive(self.archive)

    def run_script(self, extra_env=None, args=None):
        env = os.environ.copy()
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["STUB_LOG"] = str(self.log)
        env["STUB_EXISTING_ARCHIVE"] = str(self.archive)
        env.update(extra_env or {})
        command = [sys.executable, str(SCRIPT), "--chart", str(self.chart),
                   "--registry", "ghcr.io/nextgridit-team/aegis-waf-chart",
                   "--workdir", str(self.root / "work")]
        if args is not None:
            command = [sys.executable, str(SCRIPT), *args]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
        return result.returncode, result.stdout + result.stderr

    def calls(self):
        if not self.log.exists():
            return []
        return self.log.read_text(encoding="utf-8").splitlines()

    def test_publishes_a_new_version_and_signs_the_pushed_digest(self):
        code, output = self.run_script()
        self.assertEqual(code, 0, output)
        digest = "sha256:" + "0123456789abcdef" * 4
        reference = f"ghcr.io/nextgridit-team/aegis-waf-chart/aegis-waf@{digest}"
        calls = self.calls()
        self.assertTrue(calls[0].startswith("pull "), calls)
        self.assertIn("package", calls[1])
        self.assertTrue(calls[2].startswith("push "), calls)
        self.assertEqual(calls[3], f"sign --yes {reference}")
        self.assertIn(f"verify --certificate-identity-regexp", calls[4])
        self.assertIn(reference, calls[4])
        self.assertIn("Published", output)

    def test_skips_an_already_published_identical_version(self):
        code, output = self.run_script({"STUB_PULL_MODE": "same"})
        self.assertEqual(code, 0, output)
        self.assertIn("already published with the same content", output)
        self.assertEqual(len(self.calls()), 1, self.calls())

    def test_refuses_an_already_published_version_with_different_content(self):
        changed = dict(CHART_FILES)
        changed["values.yaml"] = "image:\n  tag: stable\n"
        make_archive(self.archive, changed)
        code, output = self.run_script({"STUB_PULL_MODE": "same"})
        self.assertEqual(code, 1, output)
        self.assertIn("different content", output)
        self.assertIn("bump the version", output)
        self.assertEqual(len(self.calls()), 1, self.calls())

    def test_refuses_a_pull_error_that_is_not_absent(self):
        code, output = self.run_script({"STUB_PULL_MODE": "error"})
        self.assertEqual(code, 1, output)
        self.assertIn("refusing to guess", output)
        self.assertEqual(len(self.calls()), 1, self.calls())

    def test_refuses_a_push_without_a_digest(self):
        code, output = self.run_script({"STUB_PUSH_NO_DIGEST": "1"})
        self.assertEqual(code, 1, output)
        self.assertIn("did not name the chart digest", output)
        self.assertFalse(any(call.startswith("sign ") for call in self.calls()))

    def test_refuses_when_cosign_sign_fails(self):
        code, output = self.run_script({"STUB_SIGN_FAIL": "1"})
        self.assertEqual(code, 1, output)
        self.assertIn("cosign sign failed", output)
        self.assertFalse(any(call.startswith("verify ") for call in self.calls()))

    def test_refuses_a_chart_version_that_is_not_semver(self):
        write_chart(self.chart, {"Chart.yaml": "apiVersion: v2\nname: aegis-waf\nversion: latest\n"})
        code, output = self.run_script()
        self.assertEqual(code, 1, output)
        self.assertIn("not a semantic version", output)
        self.assertEqual(self.calls(), [])

    def test_refuses_a_registry_with_a_scheme(self):
        code, output = self.run_script(args=[
            "--chart", str(self.chart), "--registry", "oci://ghcr.io/owner/repo",
        ])
        self.assertEqual(code, 1, output)
        self.assertIn("must look like", output)

    def test_refuses_an_archive_with_a_parent_path(self):
        with tarfile.open(self.archive, "w:gz") as bundle:
            payload = b"evil"
            info = tarfile.TarInfo("aegis-waf/../escape.yaml")
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
        code, output = self.run_script({"STUB_PULL_MODE": "same"})
        self.assertEqual(code, 1, output)
        self.assertIn("escapes the chart directory", output)


if __name__ == "__main__":
    unittest.main()
