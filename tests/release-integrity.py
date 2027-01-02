#!/usr/bin/env python3
"""Guard the release bindings and exercise the tag resolver on synthetic refs.

A named release publishes one tag commit: the image, the packaged rules, the
descriptor and the descriptor branch. These tests hold that promise without
touching a real tag, registry or release:

* the resolver is exercised against disposable git repositories carrying
  synthetic refs (lightweight tag, annotated tag, branch, wrong commit, missing
  and malformed tags, release candidate tags), and
* the workflow files are asserted to keep the bindings that make the resolved
  commit authoritative - no manual-dispatch publication path, the image built
  from `inputs.release_sha`, the release job checked out at
  `needs.resolve.outputs.sha`, and the descriptor branch created at
  `$SOURCE_SHA` rather than the triggering `$GITHUB_SHA` - and to keep the
  release kind (`prerelease=true|false`) decided once by the resolver, with
  candidates published as pre-releases that skip the branch, the changelog and
  any image tag move, and no release run moving `latest`.
* the shell of the publishing steps is run with stand-ins for `gh` and
  `docker`, for one candidate and one final tag, and the exact calls checked.
"""
import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "scripts/release-manifest.py"
NOTES = ROOT / "scripts/release-notes.py"
CHANGELOG_TOOL = ROOT / "scripts/changelog.py"
RELEASE = ROOT / ".github/workflows/release.yml"
IMAGE = ROOT / ".github/workflows/image.yml"

IMAGE_NAME = "ghcr.io/nextgridit-team/aegis-waf"
FAKE_DIGEST = "sha256:" + "b" * 64
ARM64_DIGEST = "sha256:" + "c" * 64
REVISION = "a" * 40
RELEASE_ASSETS = [
    "release-assets/release.json",
    "release-assets/community-rules.zip",
    "release-assets/community-rules.zip.bundle",
    "release-assets/release.json.bundle",
    "release-assets/release-evidence.json",
]


def parse_steps(workflow_text):
    """Return every named step of a workflow as {name, if, run, env}.

    A small block reader keeps the test stdlib-only: steps start at `- name:`,
    their keys sit two spaces deeper, and a `run: |` body is dedented.
    """
    steps = []
    lines = workflow_text.splitlines()
    for index, line in enumerate(lines):
        if not line.strip().startswith("- name: "):
            continue
        indent = len(line) - len(line.lstrip())
        step = {"name": line.strip()[len("- name: "):].strip(), "if": "", "run": "", "env": {}}
        body = []
        for follow in lines[index + 1:]:
            if follow.strip() and (len(follow) - len(follow.lstrip())) <= indent:
                break
            body.append(follow)
        key_indent = indent + 2
        current = ""
        run_lines = []
        for row in body:
            if not row.strip():
                continue
            row_indent = len(row) - len(row.lstrip())
            if row_indent == key_indent:
                key, _, value = row.strip().partition(":")
                current = key
                if key == "if":
                    step["if"] = value.strip()
                elif key == "run" and value.strip() not in ("|", "|-", ">"):
                    step["run"] = value.strip()
            elif current == "run":
                run_lines.append(row)
            elif current == "env":
                key, _, value = row.strip().partition(":")
                step["env"][key.strip()] = value.strip()
        if run_lines:
            step["run"] = textwrap.dedent("\n".join(run_lines))
        steps.append(step)
    return steps


def find_step(workflow_text, name):
    """Return the named workflow step, or fail loudly."""
    for step in parse_steps(workflow_text):
        if step["name"] == name:
            return step
    raise AssertionError(f"workflow has no step named {name!r}")


def non_comment_lines(workflow_text):
    """Return the workflow lines that are not YAML comments."""
    return [line for line in workflow_text.splitlines() if not line.strip().startswith("#")]


class TagResolverTests(unittest.TestCase):
    """Resolve synthetic refs the way a tag push presents them."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-release-tag-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q", "-b", "main")
        (self.root / "README.md").write_text("release fixture\n")
        self.git("add", ".")
        self.commit("Base commit")
        self.base = self.head()

    def git(self, *args, check=True):
        return subprocess.run(
            ["git", "-c", "user.name=Release test", "-c", "user.email=release-test@example.invalid", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=check,
        )

    def commit(self, message):
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def head(self):
        return self.git("rev-parse", "HEAD").stdout.strip()

    def resolve(self, *args):
        return subprocess.run(
            ["python3", str(RESOLVER), "resolve", "--repo", str(self.root), *args],
            capture_output=True,
            text=True,
        )

    def test_lightweight_tag_push_resolves_to_its_commit(self):
        self.git("tag", "v1.2.3")
        result = self.resolve("--tag", "v1.2.3", "--expect-head")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("tag=v1.2.3", result.stdout)
        self.assertIn(f"sha={self.base}", result.stdout)
        self.assertIn("prerelease=false", result.stdout)

    def test_annotated_tag_resolves_to_the_tagged_commit(self):
        """An annotated tag names a tag object; the release binds to its commit."""
        self.git("tag", "-a", "v1.2.3", "-m", "Release 1.2.3")
        evidence = self.root / "tag.json"
        result = self.resolve("--tag", "v1.2.3", "--expect-head", "--write-evidence", str(evidence))
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(evidence.read_text())
        self.assertEqual(record["commit_sha"], self.base)
        self.assertEqual(record["tag_object_type"], "tag")
        self.assertNotEqual(record["tag_object_sha"], self.base)
        self.assertFalse(record["prerelease"])
        self.assertIn("annotated", result.stdout)

    def test_resolution_writes_outputs_and_evidence(self):
        self.git("tag", "v0.1.0")
        output = self.root / "github_output"
        evidence = self.root / "release-evidence/tag.json"
        result = self.resolve(
            "--tag", "v0.1.0", "--expect-head", "--write-output", str(output), "--write-evidence", str(evidence)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), f"tag=v0.1.0\nsha={self.base}\nprerelease=false\n")
        record = json.loads(evidence.read_text())
        self.assertEqual(record["tag"], "v0.1.0")
        self.assertEqual(record["commit_sha"], self.base)
        self.assertEqual(record["tag_object_type"], "commit")
        self.assertIsNone(record["tag_object_sha"])
        self.assertTrue(record["expected_head"])
        self.assertFalse(record["prerelease"])

    def test_lightweight_candidate_tag_writes_prerelease_true(self):
        self.git("tag", "v1.0.0-rc1")
        output = self.root / "github_output"
        evidence = self.root / "tag.json"
        result = self.resolve(
            "--tag", "v1.0.0-rc1", "--expect-head", "--write-output", str(output), "--write-evidence", str(evidence)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), f"tag=v1.0.0-rc1\nsha={self.base}\nprerelease=true\n")
        record = json.loads(evidence.read_text())
        self.assertTrue(record["prerelease"])
        self.assertEqual(record["tag_object_type"], "commit")
        self.assertIn("release candidate", result.stdout)

    def test_annotated_candidate_tag_resolves_to_the_tagged_commit(self):
        self.git("tag", "-a", "v1.0.0-rc2", "-m", "Release candidate 2")
        evidence = self.root / "tag.json"
        result = self.resolve("--tag", "v1.0.0-rc2", "--expect-head", "--write-evidence", str(evidence))
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(evidence.read_text())
        self.assertEqual(record["commit_sha"], self.base)
        self.assertEqual(record["tag_object_type"], "tag")
        self.assertTrue(record["prerelease"])

    def test_tag_on_another_commit_is_refused(self):
        """A run whose ref is not the tag commit must publish nothing."""
        self.git("tag", "v1.2.3", self.base)
        self.commit("Moved on")
        result = self.resolve("--tag", "v1.2.3", "--expect-head")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different revisions", result.stderr)

    def test_tag_on_another_commit_resolves_without_the_binding(self):
        self.git("tag", "v1.2.3", self.base)
        self.commit("Moved on")
        result = self.resolve("--tag", "v1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"sha={self.base}", result.stdout)

    def test_missing_tag_is_refused(self):
        result = self.resolve("--tag", "v9.9.9", "--expect-head")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no tag named", result.stderr)

    def test_branch_named_like_a_tag_is_refused(self):
        self.git("branch", "v1.2.3")
        result = self.resolve("--tag", "v1.2.3", "--expect-head")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is a branch, not a tag", result.stderr)

    def test_malformed_tags_are_refused(self):
        for tag in (
            "",
            "1.2.3",
            "V1.2.3",
            "v1.2",
            "v1.2.3.4",
            "v01.2.3",
            "v1.02.3",
            "v1.2.03",
            "v1.2.3-rc",
            "v1.2.3-rc0",
            "v1.2.3-rc01",
            "v1.2.3-RC1",
            "v1.2.3-rc.1",
            "v1.2.3-rc1.2",
            "v1.2.3-beta1",
            "v1.2.3-rc1+build",
            "v1.2.3+build",
            "release-v1.2.3",
            "release/v1.2.3",
            "v",
            "v1..3",
        ):
            with self.subTest(tag=tag):
                # A syntactically creatable tag must still be refused by the
                # validator; names git rejects are refused before any lookup.
                subprocess.run(
                    ["git", "-c", "user.name=Release test", "-c", "user.email=release-test@example.invalid", "tag", tag],
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                )
                result = self.resolve("--tag", tag)
                self.assertNotEqual(result.returncode, 0, f"{tag!r} was accepted")
                self.assertIn("release-manifest:", result.stderr)

    def test_supported_tags_are_accepted_with_the_right_kind(self):
        for tag, kind in (
            ("v0.0.1", "false"),
            ("v1.2.3", "false"),
            ("v10.20.30", "false"),
            ("v0.0.1-rc1", "true"),
            ("v1.0.0-rc1", "true"),
            ("v10.20.30-rc12", "true"),
        ):
            with self.subTest(tag=tag):
                self.git("tag", tag)
                result = self.resolve("--tag", tag)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"prerelease={kind}", result.stdout)

    def test_trailing_newline_is_refused(self):
        """A trailing newline must not slip past the tag pattern."""
        self.git("tag", "v1.2.3")
        result = self.resolve("--tag", "v1.2.3\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a supported release tag", result.stderr)
        result = self.resolve("--tag", "v1.2.3-rc1\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a supported release tag", result.stderr)


class RemoteTagFetchTests(unittest.TestCase):
    """Fetching the tag from a remote, the way the release jobs do."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-release-remote-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.origin = self.root / "origin.git"
        self.work = self.root / "work"
        self.git("init", "-q", "--bare", str(self.origin))
        self.git("init", "-q", "-b", "main", str(self.work))
        self.commit(self.work, "Base commit")
        self.base = self.rev(self.work, "HEAD")
        self.git("-C", str(self.work), "remote", "add", "origin", str(self.origin))
        self.git("-C", str(self.work), "push", "-q", "origin", "main")
        self.tag = "v1.2.3"
        self.git("-C", str(self.origin), "tag", self.tag, self.base)
        self.runner = self.root / "runner"
        self.git("clone", "-q", "--no-tags", "--depth=1", "--branch", "main", self.origin.as_uri(), str(self.runner))

    def git(self, *args):
        return subprocess.run(
            [
                "git",
                "-c", "user.name=Release test",
                "-c", "user.email=release-test@example.invalid",
                *args,
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=True,
        )

    def commit(self, repo, message):
        self.git("-C", str(repo), "commit", "-q", "--allow-empty", "-m", message)

    def rev(self, repo, ref):
        return self.git("-C", str(repo), "rev-parse", ref).stdout.strip()

    def resolve(self):
        return subprocess.run(
            [
                "python3",
                str(RESOLVER),
                "resolve",
                "--repo", str(self.runner),
                "--tag", self.tag,
                "--fetch-remote", "origin",
                "--expect-head",
            ],
            capture_output=True,
            text=True,
        )

    def test_shallow_runner_fetches_the_tag_and_resolves_it(self):
        result = self.resolve()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"sha={self.base}", result.stdout)

    def test_tag_moved_on_the_remote_is_refused(self):
        """The fetch must not silently overwrite a tag that moved after checkout."""
        self.assertEqual(self.resolve().returncode, 0)
        self.commit(self.work, "Moved on")
        self.git("-C", str(self.work), "push", "-q", "origin", "main")
        moved = self.rev(self.work, "HEAD")
        self.git("-C", str(self.origin), "update-ref", f"refs/tags/{self.tag}", moved)
        result = self.resolve()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not fetch tag", result.stderr)


class StableTagDecisionTests(unittest.TestCase):
    """Only the newest final release moves the stable image tag."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-stable-tag-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.origin = self.root / "origin.git"
        self.work = self.root / "work"
        self.git("init", "-q", "--bare", str(self.origin))
        self.git("init", "-q", "-b", "main", str(self.work))
        self.commit("Base commit")
        self.base = self.git("-C", str(self.work), "rev-parse", "HEAD").stdout.strip()
        self.git("-C", str(self.work), "remote", "add", "origin", str(self.origin))
        self.git("-C", str(self.work), "push", "-q", "origin", "main")

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=Release test", "-c", "user.email=release-test@example.invalid", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )

    def commit(self, message):
        self.git("-C", str(self.work), "commit", "-q", "--allow-empty", "-m", message)

    def tag(self, name):
        """Create a tag on the fixture commit and push it to the remote."""
        self.git("-C", str(self.work), "tag", name, self.base)
        self.git("-C", str(self.work), "push", "-q", "origin", f"refs/tags/{name}")

    def run_stable(self, tag, prerelease="false", *extra, remote="origin"):
        result = subprocess.run(
            [
                "python3",
                str(RESOLVER),
                "stable",
                "--tag",
                tag,
                "--prerelease",
                prerelease,
                "--repo",
                str(self.work),
                "--remote",
                remote,
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode is None:
            raise AssertionError("git ls-remote returned no exit status")
        return result

    def decide(self, tag, prerelease="false"):
        result = self.run_stable(tag, prerelease)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [line for line in result.stdout.splitlines() if line.startswith("stable=")]
        self.assertEqual(len(lines), 1, result.stdout)
        return lines[0].split("=", 1)[1]

    def test_final_release_moves_stable_when_it_is_the_newest(self):
        self.tag("v0.9.0")
        self.tag("v1.0.0")
        self.assertEqual(self.decide("v1.0.0"), "true")

    def test_candidate_release_never_moves_stable(self):
        self.tag("v1.0.0")
        self.tag("v1.1.0-rc1")
        self.assertEqual(self.decide("v1.1.0-rc1", "true"), "false")

    def test_first_candidate_with_no_final_release_moves_no_stable(self):
        self.tag("v1.0.0-rc1")
        self.assertEqual(self.decide("v1.0.0-rc1", "true"), "false")

    def test_patch_for_an_older_version_leaves_stable_alone(self):
        self.tag("v1.0.0")
        self.tag("v1.1.0")
        self.tag("v1.0.1")
        self.assertEqual(self.decide("v1.0.1"), "false")
        self.assertEqual(self.decide("v1.1.0"), "true")

    def test_release_candidate_does_not_count_as_a_newer_final_release(self):
        self.tag("v1.0.0")
        self.tag("v1.1.0-rc1")
        self.tag("v1.0.1")
        self.assertEqual(self.decide("v1.0.1"), "true")

    def test_versions_are_compared_as_numbers(self):
        self.tag("v1.9.0")
        self.tag("v1.10.0")
        self.assertEqual(self.decide("v1.9.0"), "false")
        self.assertEqual(self.decide("v1.10.0"), "true")

    def test_unrelated_tags_are_ignored(self):
        self.tag("v1.0.0")
        for name in ("v2.0.0-beta1", "release-v2.0.0", "v2.0.0-rc", "v2.0.0-rc01", "stable"):
            self.tag(name)
        self.assertEqual(self.decide("v1.0.0"), "true")

    def test_reexamining_the_newest_final_release_moves_stable_to_it(self):
        self.tag("v1.0.0")
        self.tag("v1.1.0")
        self.assertEqual(self.decide("v1.1.0"), "true")

    def test_decision_is_written_for_the_workflow(self):
        self.tag("v1.0.0")
        output = self.root / "github_output"
        result = self.run_stable("v1.0.0", "false", "--write-output", str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), "stable=true\n")

    def test_inconsistent_release_kind_is_refused(self):
        self.tag("v1.0.0")
        self.tag("v1.1.0-rc1")
        for tag, prerelease in (
            ("v1.0.0", "true"),
            ("v1.1.0-rc1", "false"),
            ("v1.0.0", ""),
            ("v1.0.0", "maybe"),
            ("v1.0.0", "True"),
        ):
            with self.subTest(tag=tag, prerelease=prerelease):
                result = self.run_stable(tag, prerelease)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("release-manifest:", result.stderr)

    def test_malformed_tags_are_refused(self):
        for tag in ("", "1.2.3", "v1.2", "v1.2.3-rc", "v1.2.3\n", "release-v1.2.3"):
            with self.subTest(tag=tag):
                result = self.run_stable(tag, "false")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("release-manifest:", result.stderr)

    def test_unreadable_remote_is_refused(self):
        self.tag("v1.0.0")
        result = self.run_stable("v1.0.0", "false", remote="missing-remote")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not list tags", result.stderr)

    def test_remote_that_looks_like_an_option_is_refused(self):
        self.tag("v1.0.0")
        result = subprocess.run(
            [
                "python3",
                str(RESOLVER),
                "stable",
                "--tag",
                "v1.0.0",
                "--prerelease",
                "false",
                "--repo",
                str(self.work),
                "--remote=--upload-pack=echo",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release-manifest:", result.stderr)


class EvidenceTests(unittest.TestCase):
    """The candidate record must name the source SHA, digest and artifacts."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-release-evidence-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("release.json", "community-rules.zip", "release.json.bundle", "community-rules.zip.bundle"):
            (self.root / name).write_bytes(f"{name} bytes".encode())
        self.sha = "a" * 40
        self.digest = "sha256:" + "b" * 64

    def evidence(self, *args):
        return subprocess.run(
            ["python3", str(RESOLVER), "evidence", "--output", str(self.root / "evidence.json"), *args],
            capture_output=True,
            text=True,
        )

    def base(self, *extra, tag="v1.2.3", prerelease="false"):
        return [
            "--tag", tag,
            "--prerelease", prerelease,
            "--source-sha", self.sha,
            "--digest", self.digest,
            *extra,
            "--platform", "linux/amd64",
            "--platform", "linux/arm64",
        ]

    def base_without_platforms(self, tag="v1.2.3", prerelease="false"):
        return [
            "--tag", tag,
            "--prerelease", prerelease,
            "--source-sha", self.sha,
            "--digest", self.digest,
        ]

    def artifacts(self):
        return [
            "--artifact", str(self.root / "release.json"),
            "--artifact", str(self.root / "community-rules.zip"),
        ]

    def record(self):
        return json.loads((self.root / "evidence.json").read_text())

    def test_record_binds_tag_commit_digest_and_fingerprints(self):
        result = self.evidence(*self.base(), *self.artifacts())
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.record()
        self.assertEqual(record["tag"], "v1.2.3")
        self.assertIs(record["prerelease"], False)
        self.assertEqual(record["source_sha"], self.sha)
        self.assertEqual(record["image"], f"ghcr.io/nextgridit-team/aegis-waf@{self.digest}")
        self.assertEqual(record["image_digest"], self.digest)
        self.assertEqual(record["platforms"], ["linux/amd64", "linux/arm64"])
        self.assertEqual(record["signature_identity"], "https://github.com/nextgridit-team/Aegis-WAF/.github/workflows/release.yml@refs/tags/v1.2.3")
        self.assertEqual(record["artifacts"]["release.json"]["bytes"], len(b"release.json bytes"))
        self.assertEqual(len(record["artifacts"]["release.json"]["sha256"]), 64)

    def test_platforms_are_required_and_validated(self):
        """The evidence names the whole multi-platform image, never just one platform."""
        missing = self.evidence(*self.base_without_platforms(), *self.artifacts())
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("--platform", missing.stderr)
        for platform in ("arm64", "linux/", "windows/amd64", "linux/amd64/x"):
            with self.subTest(platform=platform):
                result = self.evidence(*self.base("--platform", platform), *self.artifacts())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--platform", result.stderr)

    def test_repeated_platforms_are_recorded_once(self):
        result = self.evidence(*self.base("--platform", "linux/arm64"), *self.artifacts())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.record()["platforms"], ["linux/amd64", "linux/arm64"])

    def test_candidate_record_says_it_is_a_candidate(self):
        result = self.evidence(*self.base(tag="v1.2.3-rc1", prerelease="true"), *self.artifacts())
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.record()
        self.assertEqual(record["tag"], "v1.2.3-rc1")
        self.assertIs(record["prerelease"], True)
        self.assertEqual(
            record["signature_identity"],
            "https://github.com/nextgridit-team/Aegis-WAF/.github/workflows/release.yml@refs/tags/v1.2.3-rc1",
        )

    def test_malformed_inputs_are_refused(self):
        for args in (
            ("--tag", "v1.2.3", "--prerelease", "false", "--source-sha", "abc", "--digest", self.digest),
            ("--tag", "v1.2.3", "--prerelease", "false", "--source-sha", self.sha, "--digest", "sha256:xyz"),
            ("--tag", "v1.2.3", "--prerelease", "false", "--source-sha", self.sha, "--digest", "latest"),
            ("--tag", "v1.2.3-rc", "--prerelease", "true", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3-rc0", "--prerelease", "true", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3-rc01", "--prerelease", "true", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3-beta1", "--prerelease", "true", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3-rc1+build", "--prerelease", "true", "--source-sha", self.sha, "--digest", self.digest),
        ):
            with self.subTest(args=args):
                result = self.evidence("--platform", "linux/amd64", *args, *self.artifacts())
                self.assertNotEqual(result.returncode, 0)

    def test_release_kind_must_be_exactly_true_or_false(self):
        """The evidence step reads the resolver output, never the tag text."""
        for extra in (
            (),
            ("--prerelease", ""),
            ("--prerelease", "True"),
            ("--prerelease", "FALSE"),
            ("--prerelease", "1"),
            ("--prerelease", "0"),
            ("--prerelease", "candidate"),
        ):
            with self.subTest(extra=extra):
                args = [
                    "--tag", "v1.2.3",
                    "--source-sha", self.sha,
                    "--digest", self.digest,
                    *extra,
                ]
                result = self.evidence("--platform", "linux/amd64", *args, *self.artifacts())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--prerelease", result.stderr)

    def test_trailing_newlines_are_refused(self):
        """A trailing newline must not slip past the tag, SHA or digest pattern."""
        for args in (
            ("--tag", "v1.2.3\n", "--prerelease", "false", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3", "--prerelease", "false", "--source-sha", self.sha + "\n", "--digest", self.digest),
            ("--tag", "v1.2.3", "--prerelease", "false", "--source-sha", self.sha, "--digest", self.digest + "\n"),
            (
                "--tag", "v1.2.3",
                "--prerelease", "false",
                "--source-sha", self.sha,
                "--digest", self.digest,
                "--image", "ghcr.io/nextgridit-team/aegis-waf\n",
            ),
        ):
            with self.subTest(args=args):
                result = self.evidence("--platform", "linux/amd64", *args, *self.artifacts())
                self.assertNotEqual(result.returncode, 0)

    def test_missing_artifact_is_refused(self):
        result = self.evidence(
            *self.base(), "--artifact", str(self.root / "absent.zip")
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing from the workspace", result.stderr)


class ReleaseNotesTests(unittest.TestCase):
    """The notes a candidate publishes say what it is and what it is not."""

    def notes(self, *args):
        return subprocess.run(
            ["python3", str(NOTES), *args],
            capture_output=True,
            text=True,
        )

    def test_candidate_notes_say_testing_not_production(self):
        result = self.notes("--tag", "v1.0.0-rc1", "--prerelease", "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("## Aegis-WAF v1.0.0-rc1", result.stdout)
        self.assertIn("release candidate for testing, not for production", result.stdout)
        self.assertIn("published as a GitHub pre-release", result.stdout)
        self.assertIn("does not assemble the changelog", result.stdout)
        self.assertIn(f"{IMAGE_NAME}:v1.0.0-rc1", result.stdout)
        self.assertNotIn("### Upgrade order", result.stdout)
        self.assertNotIn("Merge the `release/", result.stdout)

    def test_final_notes_keep_the_upgrade_order(self):
        result = self.notes("--tag", "v1.0.0", "--prerelease", "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("## Aegis-WAF v1.0.0", result.stdout)
        self.assertIn("### Upgrade order", result.stdout)
        self.assertIn("Merge the `release/v1.0.0` branch", result.stdout)
        self.assertNotIn("not for production", result.stdout)

    def test_notes_say_verifying_the_image_needs_cosign_3(self):
        for prerelease, tag in (("true", "v1.0.0-rc1"), ("false", "v1.0.0")):
            with self.subTest(prerelease=prerelease):
                result = self.notes("--tag", tag, "--prerelease", prerelease)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Verifying the image needs cosign 3", result.stdout)
                self.assertIn("no signatures found", result.stdout)
                self.assertIn("does not mean the release is unsigned", result.stdout)

    def test_release_kind_must_be_exactly_true_or_false(self):
        for extra in ((), ("--prerelease", "True"), ("--prerelease", "1"), ("--prerelease", "")):
            with self.subTest(extra=extra):
                result = self.notes("--tag", "v1.0.0", *extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--prerelease", result.stderr)


class CandidateChangelogRefusalTests(unittest.TestCase):
    """Changelog assembly keeps refusing a candidate version, leaving fragments."""

    def test_assemble_refuses_a_candidate_version(self):
        spec = importlib.util.spec_from_file_location("aegis_changelog_under_test", CHANGELOG_TOOL)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="aegis-release-changelog-") as temp:
            root = Path(temp)
            (root / "changelog.d").mkdir()
            fragment = root / "changelog.d" / "92-release.md"
            fragment.write_text("---\ncategory: Security\ntitle: Release\n---\n- Entry.\n")
            changelog = root / "CHANGELOG.md"
            original = "# Change history\n\nIntro.\n\n## Unreleased\n\nPointer.\n"
            changelog.write_text(original)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = module.cmd_assemble(root, "v1.0.0-rc1", "2026-12-24")
            self.assertEqual(code, 1)
            self.assertIn("must look like", err.getvalue())
            self.assertTrue(fragment.is_file(), "a refused assembly must keep the fragments")
            self.assertEqual(changelog.read_text(), original)


class WorkflowBindingTests(unittest.TestCase):
    """The workflows must keep the resolved tag commit authoritative."""

    @classmethod
    def setUpClass(cls):
        cls.release = RELEASE.read_text()
        cls.image = IMAGE.read_text()

    def assertContains(self, text, needle, where):
        self.assertIn(needle, text, f"{where} lost: {needle}")

    def test_release_publishes_only_from_a_tag_push(self):
        self.assertNotIn("workflow_dispatch", self.release)
        self.assertNotIn("inputs.tag", self.release)
        self.assertContains(self.release, "tags: ['v*']", "the tag trigger")
        self.assertContains(self.release, '[ "$GITHUB_REF_TYPE" != "tag" ]', "the ref-type refusal")

    def test_resolution_precedes_build_and_release(self):
        self.assertContains(self.release, "  resolve:", "the resolve job")
        self.assertContains(self.release, "needs: resolve", "build depending on resolve")
        self.assertContains(self.release, "needs: [resolve, build]", "release depending on both")
        self.assertContains(self.release, "scripts/release-manifest.py resolve", "the resolver call")
        self.assertContains(self.release, "--expect-head", "the tag-push binding")

    def test_release_kind_is_decided_once_by_the_resolver(self):
        self.assertContains(
            self.release, "prerelease: ${{ steps.tag.outputs.prerelease }}", "the prerelease job output"
        )
        self.assertContains(
            self.release, "PRERELEASE: ${{ needs.resolve.outputs.prerelease }}", "the release job env from the output"
        )
        self.assertContains(
            self.release,
            "release_prerelease: ${{ needs.resolve.outputs.prerelease }}",
            "the image build input from the output",
        )
        for name in ("Refuse an unknown release kind from the resolver", "Refuse to publish an unknown release kind"):
            step = find_step(self.release, name)
            self.assertIn("true|false", step["run"], f"{name} must accept only true or false")
            self.assertIn("exit 1", step["run"], f"{name} must refuse anything else")
        self.assertNotIn("-rc", "\n".join(non_comment_lines(self.release)),
                         "no release step may decide the kind from the tag text")

    def test_image_build_takes_the_release_kind_and_refuses_a_tag_without_it(self):
        self.assertContains(self.image, "release_prerelease:", "image.yml declaring release_prerelease")
        step = find_step(self.image, "Refuse a release tag without its release kind")
        self.assertContains(step["run"], "true|false", "the kind refusal")
        self.assertIn("RELEASE_PRERELEASE", step["env"], "the guard reads the input")
        self.assertNotIn("-rc", "\n".join(non_comment_lines(self.image)),
                         "image.yml may not decide the kind from the tag text")

    def test_publish_job_decides_and_applies_the_stable_tag(self):
        decision = find_step(self.image, "Decide whether this release moves the stable tag")
        self.assertEqual(decision["if"], "inputs.release_tag != ''", "only a release run decides the stable tag")
        self.assertIn("scripts/release-manifest.py stable", decision["run"])
        self.assertIn('--tag "$TAG"', decision["run"])
        self.assertIn('--prerelease "$PRERELEASE"', decision["run"])
        self.assertIn('--write-output "$GITHUB_OUTPUT"', decision["run"])
        self.assertEqual(decision["env"].get("PRERELEASE"), "${{ inputs.release_prerelease }}")
        publish = find_step(self.image, "Publish the immutable build tag and this build's moving tag")
        self.assertEqual(publish["env"].get("STABLE"), "${{ steps.stable.outputs.stable }}")
        self.assertEqual(publish["env"].get("RELEASE_PRERELEASE"), "${{ inputs.release_prerelease }}")
        self.assertLess(
            self.image.index("Decide whether this release moves the stable tag"),
            self.image.index("Publish the immutable build tag and this build's moving tag"),
            "the stable decision must precede the publish step",
        )

    def test_image_is_built_from_the_resolved_commit(self):
        self.assertContains(self.release, "release_sha: ${{ needs.resolve.outputs.sha }}", "the image build input")
        self.assertContains(self.release, "release_tag: ${{ needs.resolve.outputs.tag }}", "the image release tag")
        self.assertContains(self.image, "release_sha:", "image.yml declaring release_sha")
        self.assertContains(self.image, "ref: ${{ inputs.release_sha || github.sha }}", "the image checkout")
        self.assertContains(
            self.image, "org.opencontainers.image.revision=${{ inputs.release_sha || github.sha }}", "the revision label"
        )
        self.assertContains(self.image, "Refuse a release tag without its commit", "the tag-without-commit guard")

    def test_release_job_checks_out_the_resolved_commit(self):
        self.assertContains(self.release, "ref: ${{ needs.resolve.outputs.sha }}", "the release checkout")
        self.assertContains(self.release, "github.ref_name", "the resolved tag name")
        self.assertContains(self.release, '"$(git rev-parse HEAD)" != "$SOURCE_SHA"', "the workspace binding check")
        self.assertContains(self.release, "SOURCE_SHA: ${{ needs.resolve.outputs.sha }}", "the source SHA env")

    def test_descriptor_branch_uses_the_resolved_commit(self):
        self.assertNotIn("$GITHUB_SHA", self.release)
        self.assertContains(self.release, '-f sha="$SOURCE_SHA"', "the descriptor branch base")

    def test_release_publishes_the_schema_channel_descriptor_and_package(self):
        step = find_step(self.release, "Resolve the community feed channel for this release")
        self.assertIn("scripts/rule-feed-channel.py", step["run"])
        self.assertIn('--write-output "$GITHUB_OUTPUT"', step["run"])
        publish = find_step(self.release, "Publish the signed descriptor branch for merge")
        self.assertEqual(publish["env"].get("DESCRIPTOR"), "${{ steps.feed.outputs.descriptor }}")
        self.assertEqual(publish["env"].get("PACKAGE"), "${{ steps.feed.outputs.package }}")
        self.assertIn('--arg descriptor "$DESCRIPTOR"', publish["run"])
        self.assertIn('--arg package "$PACKAGE"', publish["run"])
        self.assertIn("{path: $descriptor,", publish["run"])
        self.assertIn("{path: $package,", publish["run"])
        self.assertIn('release-assets/community-rules.zip', publish["run"])

    def test_signatures_are_verified_under_the_tag_identity(self):
        self.assertGreaterEqual(self.release.count("release\\.yml@refs/tags/"), 3, "cosign identity pins the tag ref")
        self.assertContains(self.release, '--certificate-oidc-issuer', "the OIDC issuer pin")

    def test_candidate_evidence_is_recorded_and_published(self):
        self.assertContains(self.release, "scripts/release-manifest.py evidence", "the evidence step")
        self.assertContains(self.release, '--prerelease "$PRERELEASE"', "the evidence release kind")
        self.assertContains(self.release, '--source-sha "$SOURCE_SHA"', "the evidence source SHA")
        self.assertContains(self.release, '--digest "$DIGEST"', "the evidence digest")
        self.assertContains(self.release, "release-assets/release-evidence.json", "the evidence asset")
        notes = find_step(self.release, "Render the release notes")
        self.assertContains(
            notes["run"], '--prerelease "$PRERELEASE"', "the notes read the resolver output"
        )

    def test_candidate_skips_the_changelog_and_the_release_branch(self):
        for name in ("Assemble the changelog for this release", "Publish the signed descriptor branch for merge"):
            step = find_step(self.release, name)
            self.assertEqual(
                step["if"],
                "needs.resolve.outputs.prerelease == 'false'",
                f"{name} must run only for a final release from the one output",
            )
        gated = {step["name"] for step in parse_steps(self.release) if "prerelease" in step["if"]}
        self.assertEqual(
            gated,
            {"Assemble the changelog for this release", "Publish the signed descriptor branch for merge"},
            "only the final-release steps may be conditioned on the release kind",
        )

    def test_chart_is_published_from_the_resolved_commit_only_for_a_final_release(self):
        self.assertContains(self.release, "  chart:\n", "the chart publishing job")
        self.assertContains(self.release, "if: needs.resolve.outputs.prerelease == 'false'",
                            "the final-release guard on the chart job")
        self.assertContains(self.release, "CHART_REGISTRY: ghcr.io/nextgridit-team/aegis-waf-chart",
                            "the chart registry")
        self.assertContains(self.release, "scripts/publish-helm-chart.py", "the chart publisher")
        self.assertContains(self.release, "packages: write", "the chart push permission")
        self.assertContains(self.release, "id-token: write", "the keyless signing permission")
        self.assertContains(self.release, "ref: ${{ needs.resolve.outputs.sha }}", "the chart checkout")
        self.assertContains(self.release, "release\\.yml@refs/tags/", "the cosign identity")

    def test_remote_tag_is_re_verified_before_the_release_is_created(self):
        step = "Re-verify the remote tag still names the release commit"
        self.assertContains(self.release, step, "the remote tag re-verification step")
        self.assertLess(self.release.index(step), self.release.index("gh release create"),
                        "the remote tag must be re-verified before the release is created")
        self.assertContains(self.release, 'if [ "$verified" != "$SOURCE_SHA" ]; then', "the moved-tag refusal")
        recheck = find_step(self.release, step)
        self.assertEqual(recheck["if"], "", "the moved-tag re-check must run for candidates and final releases")


class PublishShellTests(unittest.TestCase):
    """Run the publishing steps' shell with stand-ins for gh and docker."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-release-shell-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stubs = self.root / "stubs"
        self.stubs.mkdir()
        self.log = self.root / "calls.log"
        self.write_stub("gh", "")
        self.write_stub(
            "docker",
            'if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then\n'
            '  case "$*" in\n'
            '    *".Image.OS"*)\n'
            # The staged-image check reads the platform and source revision of
            # each digest; answer with the values the test configured.
            '      platform="unknown"\n'
            '      for arg in "$@"; do\n'
            '        case "$arg" in\n'
            '          *"@$STUB_AMD64_DIGEST") platform="$STUB_AMD64_PLATFORM" ;;\n'
            '          *"@$STUB_ARM64_DIGEST") platform="$STUB_ARM64_PLATFORM" ;;\n'
            '        esac\n'
            '      done\n'
            '      printf \'%s %s\\n\' "$platform" "$STUB_REVISION"\n'
            '      ;;\n'
            '    *)\n'
            '      printf \'%s\\n\' "$STUB_DIGEST"\n'
            '      ;;\n'
            '  esac\n'
            'fi\n',
        )

    def write_stub(self, name, extra):
        body = (
            "#!/usr/bin/env bash\n"
            "set -eu\n"
            'printf \'%s\' "' + name + '" >> "$STUB_LOG"\n'
            'for arg in "$@"; do printf \'\\t%s\' "$arg" >> "$STUB_LOG"; done\n'
            'printf \'\\n\' >> "$STUB_LOG"\n'
            + extra
        )
        path = self.stubs / name
        path.write_text(body)
        path.chmod(0o755)

    def run_step(self, step, env_extra):
        """Execute one step's run block with the stub path first."""
        env = {
            "PATH": f"{self.stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "HOME": str(self.root),
            "STUB_LOG": str(self.log),
            "STUB_IMAGE": IMAGE_NAME,
            "STUB_DIGEST": FAKE_DIGEST,
            "STUB_AMD64_DIGEST": FAKE_DIGEST,
            "STUB_ARM64_DIGEST": ARM64_DIGEST,
            "STUB_AMD64_PLATFORM": "linux/amd64",
            "STUB_ARM64_PLATFORM": "linux/arm64",
            "STUB_REVISION": REVISION,
            "GITHUB_OUTPUT": str(self.root / "github_output"),
            "GITHUB_STEP_SUMMARY": str(self.root / "summary.md"),
            **env_extra,
        }
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=str(self.root),
            env=env,
            capture_output=True,
            text=True,
        )

    def calls(self):
        if not self.log.exists():
            return []
        return [line.split("\t") for line in self.log.read_text().splitlines()]

    def release_create(self, tag, prerelease):
        step = find_step(RELEASE.read_text(), "Create the GitHub release")
        result = self.run_step(step, {"TAG": tag, "PRERELEASE": prerelease})
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual(len(calls), 1)
        return calls[0]

    def test_descriptor_branch_carries_a_changelog_larger_than_one_argument(self):
        changelog = "# Changelog\n" + "- An entry with \"quotes\", \\ and ümlauts.\n" * 6000
        self.assertGreater(len(base64.b64encode(changelog.encode())), 131072, "larger than Linux allows for one argument")
        (self.root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        (self.root / "changelog.d").mkdir()
        (self.root / "release-assets").mkdir()
        (self.root / "release-assets/release.json").write_text('{"revision": 67}\n')
        package = b"PK\x03\x04fixture release package\n" * 4000
        (self.root / "release-assets/community-rules.zip").write_bytes(package)
        self.assertGreater(len(base64.b64encode(package)), 131072, "larger than Linux allows for one argument")
        for command in (["init", "-q"], ["add", "-A"],
                        ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "released"]):
            subprocess.run(["git", *command], cwd=self.root, check=True, capture_output=True)
        self.write_stub("gh", (
            'method=""\n'
            'url=""\n'
            'input_path=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    -X) method="$2"; shift 2 ;;\n'
            '    --input) input_path="$2"; shift 2 ;;\n'
            '    -f) shift 2 ;;\n'
            '    --jq) shift 2 ;;\n'
            '    -*) shift ;;\n'
            '    *) url="$1"; shift ;;\n'
            '  esac\n'
            'done\n'
            'printf \'%s %s\\n\' "$method" "$url" >> "$HOME/calls.log"\n'
            'case "$method $url" in\n'
            '  "GET "*"/git/ref/heads/"*) exit 1 ;;\n'
            '  "POST "*"/git/blobs")\n'
            '    n=$(( $(cat "$HOME/blob_count" 2>/dev/null || echo 0) + 1 ))\n'
            '    echo "$n" > "$HOME/blob_count"\n'
            '    cp "$input_path" "$HOME/blob-$n.json"\n'
            '    echo "blob-$n" ;;\n'
            '  "POST "*"/git/trees")\n'
            '    cp "$input_path" "$HOME/tree.json"\n'
            '    echo "tree-sha" ;;\n'
            '  "POST "*"/git/commits")\n'
            '    cp "$input_path" "$HOME/commit.json"\n'
            '    echo "commit-sha" ;;\n'
            '  *) echo "" ;;\n'
            'esac\n'
        ))
        step = find_step(RELEASE.read_text(), "Publish the signed descriptor branch for merge")
        result = self.run_step(step, {
            "TAG": "v1.0.0", "SOURCE_SHA": REVISION, "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SERVER_URL": "https://example.com",
            "DESCRIPTOR": "rules/community/release-v5.json", "PACKAGE": "rules/community/community-rules-v5.zip",
        })
        self.assertEqual(result.returncode, 0, result.stderr)
        bodies = [json.loads((self.root / f"blob-{n}.json").read_text()) for n in (1, 2, 3)]
        descriptor, package_body, changelog_body = bodies
        self.assertEqual(base64.b64decode(descriptor["content"].encode(), validate=True).decode(), '{"revision": 67}\n')
        self.assertEqual(base64.b64decode(package_body["content"].encode(), validate=True), package)
        self.assertEqual(base64.b64decode(changelog_body["content"].encode(), validate=True).decode(), changelog)
        tree = json.loads((self.root / "tree.json").read_text())
        self.assertEqual(
            [entry["path"] for entry in tree["tree"]],
            ["rules/community/release-v5.json", "rules/community/community-rules-v5.zip", "CHANGELOG.md"],
        )
        log = (self.root / "calls.log").read_text()
        self.assertNotIn("contents/", log, "the publish step must not write through the contents API")

    def test_candidate_release_is_a_prerelease_and_never_latest(self):
        call = self.release_create("v1.0.0-rc1", "true")
        self.assertEqual(
            call,
            [
                "gh", "release", "create", "v1.0.0-rc1",
                "--title", "v1.0.0-rc1",
                "--notes-file", "release-notes.md",
                "--verify-tag",
                "--prerelease",
                "--latest=false",
                *RELEASE_ASSETS,
            ],
        )

    def test_final_release_keeps_the_plain_github_release(self):
        call = self.release_create("v1.0.0", "false")
        self.assertEqual(
            call,
            [
                "gh", "release", "create", "v1.0.0",
                "--title", "v1.0.0",
                "--notes-file", "release-notes.md",
                "--verify-tag",
                *RELEASE_ASSETS,
            ],
        )
        self.assertNotIn("--prerelease", call)
        self.assertNotIn("--latest=false", call)

    def image_publish(self, release_tag, release_prerelease, amd64_digest=FAKE_DIGEST,
                      arm64_digest=ARM64_DIGEST, revision=REVISION, env_extra=None):
        step = find_step(IMAGE.read_text(), "Publish the immutable build tag and this build's moving tag")
        result = self.run_step(
            step,
            {
                "IMAGE": IMAGE_NAME,
                "BUILD_TAG": "sha-abc123-1-1",
                "REVISION": revision,
                "AMD64_DIGEST": amd64_digest,
                "ARM64_DIGEST": arm64_digest,
                "RELEASE_TAG": release_tag,
                "RELEASE_PRERELEASE": release_prerelease,
                **(env_extra or {}),
            },
        )
        return result

    def publish_ok(self, release_tag, release_prerelease, amd64_digest=FAKE_DIGEST,
                   arm64_digest=ARM64_DIGEST, revision=REVISION):
        result = self.image_publish(release_tag, release_prerelease, amd64_digest, arm64_digest, revision)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.calls()

    def publish_with_stable(self, release_tag, release_prerelease, stable):
        """Publish one release with an explicit stable decision and return the calls."""
        result = self.image_publish(release_tag, release_prerelease, env_extra={"STABLE": stable})
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.calls()

    def published_tags(self, calls, revision=REVISION):
        tags = []
        for call in calls:
            if call[:4] != ["docker", "buildx", "imagetools", "create"]:
                continue
            self.assertIn(f"{IMAGE_NAME}@{FAKE_DIGEST}", call, "imagetools create must combine the amd64 digest")
            self.assertIn(f"{IMAGE_NAME}@{ARM64_DIGEST}", call, "imagetools create must combine the arm64 digest")
            self.assertIn(
                f"index:org.opencontainers.image.revision={revision}", call,
                "the image index must record the source revision",
            )
            for index, argument in enumerate(call):
                if argument == "-t":
                    tags.append(call[index + 1].rsplit(":", 1)[1])
        return tags

    def test_candidate_release_publishes_only_its_version_and_immutable_tags(self):
        calls = self.publish_with_stable("v1.0.0-rc1", "true", "false")
        self.assertEqual(self.published_tags(calls), ["sha-abc123-1-1", "v1.0.0-rc1"])
        self.assertFalse(any(":latest" in " ".join(call) for call in calls))
        self.assertFalse(any(":stable" in " ".join(call) for call in calls))
        output = (self.root / "github_output").read_text()
        self.assertIn(f"digest={FAKE_DIGEST}\n", output)

    def test_newest_final_release_publishes_stable_beside_its_version_tag(self):
        calls = self.publish_with_stable("v1.0.0", "false", "true")
        self.assertEqual(self.published_tags(calls), ["sha-abc123-1-1", "v1.0.0", "stable"])
        self.assertFalse(any(":latest" in " ".join(call) for call in calls))
        output = (self.root / "github_output").read_text()
        self.assertIn(f"digest={FAKE_DIGEST}\n", output)

    def test_older_patch_release_leaves_its_version_tag_and_no_stable(self):
        calls = self.publish_with_stable("v1.0.1", "false", "false")
        self.assertEqual(self.published_tags(calls), ["sha-abc123-1-1", "v1.0.1"])
        self.assertFalse(any(":latest" in " ".join(call) for call in calls))
        self.assertFalse(any(":stable" in " ".join(call) for call in calls))
        output = (self.root / "github_output").read_text()
        self.assertIn(f"digest={FAKE_DIGEST}\n", output)

    def test_main_build_moves_latest(self):
        calls = self.publish_ok("", "")
        self.assertEqual(self.published_tags(calls), ["sha-abc123-1-1", "latest"])

    def test_publish_refuses_a_missing_or_unknown_stable_decision(self):
        for release_tag, prerelease, stable in (
            ("v1.0.0", "false", ""),
            ("v1.0.0", "false", "maybe"),
            ("v1.0.0-rc1", "true", ""),
        ):
            with self.subTest(release_tag=release_tag, prerelease=prerelease, stable=stable):
                if self.log.exists():
                    self.log.unlink()
                result = self.image_publish(release_tag, prerelease, env_extra={"STABLE": stable})
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("::error::", result.stdout + result.stderr)
                self.assertFalse(
                    any(call[:4] == ["docker", "buildx", "imagetools", "create"] for call in self.calls()),
                    "no tag may be created without a valid stable decision",
                )

    def test_publish_refuses_a_candidate_that_would_move_stable(self):
        if self.log.exists():
            self.log.unlink()
        result = self.image_publish("v1.0.0-rc1", "true", env_extra={"STABLE": "true"})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout + result.stderr)
        self.assertFalse(
            any(call[:4] == ["docker", "buildx", "imagetools", "create"] for call in self.calls()),
            "a candidate must never move the stable tag",
        )

    def test_publish_refuses_a_main_build_that_would_move_stable(self):
        if self.log.exists():
            self.log.unlink()
        result = self.image_publish("", "", env_extra={"STABLE": "true"})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout + result.stderr)
        self.assertFalse(
            any(call[:4] == ["docker", "buildx", "imagetools", "create"] for call in self.calls()),
            "a main build must never move the stable tag",
        )

    def test_publish_refuses_a_release_with_an_unknown_kind(self):
        if self.log.exists():
            self.log.unlink()
        result = self.image_publish("v1.0.0", "", env_extra={"STABLE": "true"})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout + result.stderr)
        self.assertFalse(
            any(call[:4] == ["docker", "buildx", "imagetools", "create"] for call in self.calls()),
            "no tag may be created without a valid release kind",
        )

    def test_publish_uses_the_whole_multi_platform_index_digest(self):
        calls = self.publish_ok("", "")
        create_calls = [call for call in calls if call[:4] == ["docker", "buildx", "imagetools", "create"]]
        self.assertEqual(len(create_calls), 1, "publish must create one multi-platform index")
        for digest in (FAKE_DIGEST, ARM64_DIGEST):
            self.assertIn(f"{IMAGE_NAME}@{digest}", create_calls[0])
        self.assertTrue(
            any(call[:4] == ["docker", "buildx", "imagetools", "inspect"] for call in calls),
            "publish must read the published index digest",
        )

    def test_publish_refuses_a_staged_image_with_the_wrong_platform_or_revision(self):
        for overrides in (
            {"STUB_ARM64_PLATFORM": "linux/amd64"},
            {"STUB_REVISION": "b" * 40},
        ):
            with self.subTest(overrides=overrides):
                if self.log.exists():
                    self.log.unlink()
                result = self.image_publish("", "", env_extra=overrides)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("::error::staged ", result.stdout + result.stderr)
                self.assertFalse(
                    any(call[:4] == ["docker", "buildx", "imagetools", "create"] for call in self.calls()),
                    "no tag may be created after a staged image fails verification",
                )

    def test_publish_refuses_a_missing_amd64_digest(self):
        result = self.image_publish("", "", amd64_digest="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AMD64_DIGEST is missing or malformed", result.stdout + result.stderr)

    def test_publish_refuses_a_missing_arm64_digest(self):
        result = self.image_publish("", "", arm64_digest="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ARM64_DIGEST is missing or malformed", result.stdout + result.stderr)

    def test_image_guard_refuses_a_release_tag_without_its_kind(self):
        step = find_step(IMAGE.read_text(), "Refuse a release tag without its release kind")
        for release_tag, kind, accepted in (
            ("", "", True),
            ("", "true", False),
            ("v1.0.0-rc1", "true", True),
            ("v1.0.0", "false", True),
            ("v1.0.0-rc1", "", False),
            ("v1.0.0", "", False),
            ("v1.0.0", "maybe", False),
        ):
            with self.subTest(release_tag=release_tag, kind=kind):
                result = self.run_step(step, {"RELEASE_TAG": release_tag, "RELEASE_PRERELEASE": kind})
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_release_kind_guards_refuse_anything_but_true_or_false(self):
        for name in ("Refuse an unknown release kind from the resolver", "Refuse to publish an unknown release kind"):
            step = find_step(RELEASE.read_text(), name)
            for kind, accepted in (("true", True), ("false", True), ("", False), ("True", False), ("maybe", False)):
                with self.subTest(step=name, kind=kind):
                    result = self.run_step(step, {"PRERELEASE": kind})
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)


GH_GIT_DATA_STUB = r'''#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
state = Path(os.environ["STUB_DIR"])
log = Path(os.environ["STUB_LOG"])
record = {"args": args, "method": "GET", "url": "", "fields": {}, "input": None}
rest = args[1:] if args and args[0] == "api" else []
index = 0
input_path = None
while index < len(rest):
    arg = rest[index]
    if arg in ("-X", "--method"):
        record["method"] = rest[index + 1]
        index += 2
    elif arg == "--input":
        input_path = rest[index + 1]
        index += 2
    elif arg in ("-f", "-F", "--field", "--raw-field"):
        key, _, value = rest[index + 1].partition("=")
        record["fields"][key] = value
        index += 2
    elif arg == "--jq":
        index += 2
    elif arg.startswith("-"):
        index += 1
    else:
        record["url"] = arg
        index += 1
if input_path:
    record["input"] = Path(input_path).read_text()
with log.open("a") as handle:
    handle.write(json.dumps(record) + "\n")
url = record["url"]
method = record["method"]
counter = state / "sequence"
seq = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(seq))
if method == "GET" and "/git/ref/heads/" in url:
    sys.exit(1)
if method == "POST" and url.endswith("/git/blobs"):
    payload = json.loads(record["input"])
    content = base64.b64decode(payload["content"])
    sha = hashlib.sha1(content).hexdigest()
    (state / ("blob-" + sha)).write_bytes(content)
    print(sha)
elif method == "POST" and url.endswith("/git/trees"):
    payload = json.loads(record["input"])
    (state / ("tree-" + str(seq) + ".json")).write_text(record["input"])
    print("tree-sha")
elif method == "POST" and url.endswith("/git/commits"):
    payload = json.loads(record["input"])
    (state / ("commit-" + str(seq) + ".json")).write_text(record["input"])
    print("commit-sha")
'''


class ReleaseBranchChangelogTests(unittest.TestCase):
    """The release branch step handles assembly and removes fragments in one commit."""

    TAG = "v1.2.3"
    FIXTURE_DAY = "2026-12-20"

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-release-branch-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stubs = self.root / "stubs"
        self.state = self.root / "stub-state"
        self.stubs.mkdir()
        self.state.mkdir()
        self.log = self.root / "calls.jsonl"
        stub = self.stubs / "gh"
        stub.write_text(GH_GIT_DATA_STUB, encoding="utf-8")
        stub.chmod(0o755)
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=Release test", "-c", "user.email=release-test@example.invalid", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )

    def prepare(self, *, assembled, fragments):
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "changelog.py").write_text(
            CHANGELOG_TOOL.read_text(encoding="utf-8"), encoding="utf-8"
        )
        changelog = (
            "# Change history\n\nIntro.\n\n## Unreleased\n\n"
            "Unreleased entries live in changelog.d/.\n\n"
        )
        if assembled:
            changelog += (
                f"## {self.TAG} — {self.FIXTURE_DAY}\n\n### Fixed\n\n"
                "#### Existing entry (#9)\n\n- Already assembled.\n\n"
            )
        changelog += "## v0.1.0 — 2026-12-01\n\n- Old entry stays.\n"
        (self.root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        directory = self.root / "changelog.d"
        directory.mkdir()
        (directory / "README.md").write_text("guide\n", encoding="utf-8")
        for index in range(fragments):
            (directory / f"{1000 + index}-change-{index}.md").write_text(
                f"---\ncategory: Fixed\ntitle: Change {index}\n---\n- Entry {index}.\n",
                encoding="utf-8",
            )
        rules = self.root / "rules" / "community"
        rules.mkdir(parents=True)
        (rules / "release.json").write_text('{"descriptor": "old"}\n', encoding="utf-8")
        self.git("add", "CHANGELOG.md", "changelog.d", "rules", "scripts/changelog.py")
        self.git("commit", "-q", "-m", "Tag commit")
        self.source_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.tree_sha = self.git("rev-parse", "HEAD^{tree}").stdout.strip()
        assets = self.root / "release-assets"
        assets.mkdir()
        (assets / "release.json").write_text(
            f'{{"descriptor": "signed", "tag": "{self.TAG}"}}\n', encoding="utf-8"
        )
        (assets / "community-rules.zip").write_bytes(b"PK\x03\x04fixture release package\n" * 8)

    def run_release_step(self, name):
        step = find_step(RELEASE.read_text(), name)
        env = {
            "PATH": f"{self.stubs}:/usr/bin:/bin",
            "HOME": str(self.root),
            "STUB_LOG": str(self.log),
            "STUB_DIR": str(self.state),
            "TAG": self.TAG,
            "SOURCE_SHA": self.source_sha,
            "GITHUB_REPOSITORY": "nextgridit-team/Aegis-WAF",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_STEP_SUMMARY": str(self.root / "summary.md"),
            "DESCRIPTOR": "rules/community/release.json",
            "PACKAGE": "rules/community/community-rules.zip",
        }
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=str(self.root),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def matching_calls(self, method, suffix):
        return [
            call for call in self.calls()
            if call["method"] == method and call["url"].endswith(suffix)
        ]

    def tree_payload(self):
        trees = self.matching_calls("POST", "/git/trees")
        self.assertEqual(len(trees), 1)
        return json.loads(trees[0]["input"])

    def commit_payload(self):
        commits = self.matching_calls("POST", "/git/commits")
        self.assertEqual(len(commits), 1)
        return json.loads(commits[0]["input"])

    def assert_one_git_data_publish(self):
        self.assertEqual(len(self.matching_calls("POST", "/git/commits")), 1)
        self.assertEqual(len(self.matching_calls("POST", "/git/trees")), 1)
        self.assertEqual(len(self.matching_calls("POST", "/git/blobs")), 3)
        content_calls = [call for call in self.calls() if "/contents/" in call["url"]]
        self.assertEqual(content_calls, [])

    def assert_blob_matches(self, entries, path, source):
        expected = hashlib.sha1(source.read_bytes()).hexdigest()
        self.assertEqual(entries[path]["sha"], expected)

    def test_publish_removes_more_than_150_fragments_in_one_commit(self):
        self.prepare(assembled=False, fragments=160)
        before = datetime.date.today().isoformat()
        assembled = self.run_release_step("Assemble the changelog for this release")
        after = datetime.date.today().isoformat()
        self.assertEqual(assembled.returncode, 0, assembled.stdout + assembled.stderr)
        self.assertEqual(len(list((self.root / "changelog.d").glob("[0-9]*-*.md"))), 0)
        changelog_text = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## Unreleased", changelog_text)
        headers = [day for day in (before, after) if f"## {self.TAG} — {day}" in changelog_text]
        self.assertTrue(headers, changelog_text)

        published = self.run_release_step("Publish the signed descriptor branch for merge")
        self.assertEqual(published.returncode, 0, published.stdout + published.stderr)
        self.assert_one_git_data_publish()

        tree = self.tree_payload()
        self.assertEqual(tree["base_tree"], self.tree_sha)
        entries = {entry["path"]: entry for entry in tree["tree"]}
        self.assert_blob_matches(entries, "rules/community/release.json",
                                 self.root / "release-assets" / "release.json")
        self.assert_blob_matches(entries, "rules/community/community-rules.zip",
                                 self.root / "release-assets" / "community-rules.zip")
        self.assert_blob_matches(entries, "CHANGELOG.md", self.root / "CHANGELOG.md")
        deleted = sorted(path for path, entry in entries.items() if entry.get("sha") is None)
        self.assertEqual(len(deleted), 160)
        self.assertIn("changelog.d/1000-change-0.md", deleted)
        self.assertIn("changelog.d/1159-change-159.md", deleted)

        commit = self.commit_payload()
        self.assertEqual(commit["parents"], [self.source_sha])
        self.assertEqual(commit["tree"], "tree-sha")
        ref_updates = self.matching_calls("PATCH", f"/git/refs/heads/release/{self.TAG}")
        self.assertEqual(len(ref_updates), 1)
        self.assertEqual(ref_updates[0]["fields"].get("sha"), "commit-sha")

    def test_publish_works_for_an_already_assembled_commit(self):
        self.prepare(assembled=True, fragments=0)
        before = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        assembled = self.run_release_step("Assemble the changelog for this release")
        self.assertEqual(assembled.returncode, 0, assembled.stdout + assembled.stderr)
        self.assertIn("already assembled", assembled.stdout)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(encoding="utf-8"), before)

        published = self.run_release_step("Publish the signed descriptor branch for merge")
        self.assertEqual(published.returncode, 0, published.stdout + published.stderr)
        tree = self.tree_payload()
        entries = {entry["path"]: entry for entry in tree["tree"]}
        self.assertEqual(
            set(entries),
            {"rules/community/release.json", "rules/community/community-rules.zip", "CHANGELOG.md"},
        )
        self.assertTrue(all(entry["sha"] for entry in entries.values()))
        commit = self.commit_payload()
        self.assertEqual(commit["parents"], [self.source_sha])


if __name__ == "__main__":
    unittest.main(verbosity=2)
