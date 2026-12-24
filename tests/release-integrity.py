#!/usr/bin/env python3
"""Guard the release bindings and exercise the tag resolver on synthetic refs.

A named release publishes one tag commit: the image, the packaged rules, the
descriptor and the descriptor branch. These tests hold that promise without
touching a real tag, registry or release:

* the resolver is exercised against disposable git repositories carrying
  synthetic refs (lightweight tag, annotated tag, branch, wrong commit, missing
  and malformed tags), and
* the workflow files are asserted to keep the bindings that make the resolved
  commit authoritative - no manual-dispatch publication path, the image built
  from `inputs.release_sha`, the release job checked out at
  `needs.resolve.outputs.sha`, and the descriptor branch created at
  `$SOURCE_SHA` rather than the triggering `$GITHUB_SHA`.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "scripts/release-manifest.py"
RELEASE = ROOT / ".github/workflows/release.yml"
IMAGE = ROOT / ".github/workflows/image.yml"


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
        self.assertIn(f"tag=v1.2.3", result.stdout)
        self.assertIn(f"sha={self.base}", result.stdout)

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
        self.assertIn("annotated", result.stdout)

    def test_resolution_writes_outputs_and_evidence(self):
        self.git("tag", "v0.1.0")
        output = self.root / "github_output"
        evidence = self.root / "release-evidence/tag.json"
        result = self.resolve(
            "--tag", "v0.1.0", "--expect-head", "--write-output", str(output), "--write-evidence", str(evidence)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), f"tag=v0.1.0\nsha={self.base}\n")
        record = json.loads(evidence.read_text())
        self.assertEqual(record["tag"], "v0.1.0")
        self.assertEqual(record["commit_sha"], self.base)
        self.assertEqual(record["tag_object_type"], "commit")
        self.assertIsNone(record["tag_object_sha"])
        self.assertTrue(record["expected_head"])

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
            "v1.2.3-rc1",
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

    def test_supported_tags_are_accepted(self):
        for tag in ("v0.0.1", "v1.2.3", "v10.20.30"):
            with self.subTest(tag=tag):
                self.git("tag", tag)
                result = self.resolve("--tag", tag)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_trailing_newline_is_refused(self):
        """A trailing newline must not slip past the tag pattern."""
        self.git("tag", "v1.2.3")
        result = self.resolve("--tag", "v1.2.3\n")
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

    def artifacts(self):
        return [
            "--artifact", str(self.root / "release.json"),
            "--artifact", str(self.root / "community-rules.zip"),
        ]

    def test_record_binds_tag_commit_digest_and_fingerprints(self):
        result = self.evidence("--tag", "v1.2.3", "--source-sha", self.sha, "--digest", self.digest, *self.artifacts())
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads((self.root / "evidence.json").read_text())
        self.assertEqual(record["tag"], "v1.2.3")
        self.assertEqual(record["source_sha"], self.sha)
        self.assertEqual(record["image"], f"ghcr.io/nextgridit-team/aegis-waf@{self.digest}")
        self.assertEqual(record["image_digest"], self.digest)
        self.assertEqual(record["signature_identity"], "https://github.com/nextgridit-team/Aegis-WAF/.github/workflows/release.yml@refs/tags/v1.2.3")
        self.assertEqual(record["artifacts"]["release.json"]["bytes"], len(b"release.json bytes"))
        self.assertEqual(len(record["artifacts"]["release.json"]["sha256"]), 64)

    def test_malformed_inputs_are_refused(self):
        for args in (
            ("--tag", "v1.2.3", "--source-sha", "abc", "--digest", self.digest),
            ("--tag", "v1.2.3-rc1", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3", "--source-sha", self.sha, "--digest", "sha256:xyz"),
            ("--tag", "v1.2.3", "--source-sha", self.sha, "--digest", "latest"),
        ):
            with self.subTest(args=args):
                result = self.evidence(*args, *self.artifacts())
                self.assertNotEqual(result.returncode, 0)

    def test_trailing_newlines_are_refused(self):
        """A trailing newline must not slip past the tag, SHA or digest pattern."""
        for args in (
            ("--tag", "v1.2.3\n", "--source-sha", self.sha, "--digest", self.digest),
            ("--tag", "v1.2.3", "--source-sha", self.sha + "\n", "--digest", self.digest),
            ("--tag", "v1.2.3", "--source-sha", self.sha, "--digest", self.digest + "\n"),
            (
                "--tag", "v1.2.3",
                "--source-sha", self.sha,
                "--digest", self.digest,
                "--image", "ghcr.io/nextgridit-team/aegis-waf\n",
            ),
        ):
            with self.subTest(args=args):
                result = self.evidence(*args, *self.artifacts())
                self.assertNotEqual(result.returncode, 0)

    def test_missing_artifact_is_refused(self):
        result = self.evidence(
            "--tag", "v1.2.3", "--source-sha", self.sha, "--digest", self.digest, "--artifact", str(self.root / "absent.zip")
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing from the workspace", result.stderr)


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

    def test_signatures_are_verified_under_the_tag_identity(self):
        self.assertGreaterEqual(self.release.count("release\\.yml@refs/tags/"), 3, "cosign identity pins the tag ref")
        self.assertContains(self.release, '--certificate-oidc-issuer', "the OIDC issuer pin")

    def test_candidate_evidence_is_recorded_and_published(self):
        self.assertContains(self.release, "scripts/release-manifest.py evidence", "the evidence step")
        self.assertContains(self.release, "--source-sha \"$SOURCE_SHA\"", "the evidence source SHA")
        self.assertContains(self.release, "--digest \"$DIGEST\"", "the evidence digest")
        self.assertContains(self.release, "release-assets/release-evidence.json", "the evidence asset")

    def test_remote_tag_is_re_verified_before_the_release_is_created(self):
        step = "Re-verify the remote tag still names the release commit"
        self.assertContains(self.release, step, "the remote tag re-verification step")
        self.assertLess(self.release.index(step), self.release.index("gh release create"),
                        "the remote tag must be re-verified before the release is created")
        self.assertContains(self.release, 'if [ "$verified" != "$SOURCE_SHA" ]; then', "the moved-tag refusal")


if __name__ == "__main__":
    unittest.main(verbosity=2)
