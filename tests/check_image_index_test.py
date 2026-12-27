#!/usr/bin/env python3
"""Self-test for scripts/check-image-index.py with a stand-in docker client."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check-image-index.py"
REPO = "ghcr.io/nextgridit-team/aegis-waf"
INDEX_DIGEST = "sha256:" + "b" * 64
AMD64_DIGEST = "sha256:" + "1" * 64
ARM64_DIGEST = "sha256:" + "2" * 64
ATTEST_DIGEST = "sha256:" + "3" * 64
REVISION = "a" * 40
OTHER_REVISION = "c" * 40
INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"


def manifest(digest, operating_system="linux", architecture="amd64", variant=""):
    platform = {"os": operating_system, "architecture": architecture}
    if variant:
        platform["variant"] = variant
    return {"mediaType": MANIFEST_MEDIA_TYPE, "digest": digest, "size": 100, "platform": platform}


def index_document(manifests, media_type=INDEX_MEDIA_TYPE):
    return {
        "schemaVersion": 2,
        "mediaType": media_type,
        "manifests": manifests,
    }


class ImageIndexCheckTests(unittest.TestCase):
    """The image index check accepts only the requested platforms at one revision."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-image-index-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stubs = self.root / "stubs"
        self.stubs.mkdir()
        docker = self.stubs / "docker"
        docker.write_text(
            "#!/usr/bin/env bash\n"
            "set -eu\n"
            'if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then\n'
            '  if [ "${4:-}" = "--raw" ]; then\n'
            '    cat "$STUB_INDEX"\n'
            "    exit 0\n"
            "  fi\n"
            '  case "$*" in\n'
            '    *"$STUB_AMD64_DIGEST"*) printf \'%s\\n\' "$STUB_AMD64_LABEL" ;;\n'
            '    *"$STUB_ARM64_DIGEST"*) printf \'%s\\n\' "$STUB_ARM64_LABEL" ;;\n'
            '    *) echo "unexpected inspect $*" >&2; exit 1 ;;\n'
            "  esac\n"
            "  exit 0\n"
            "fi\n"
            'echo "unexpected docker $*" >&2\n'
            "exit 1\n",
            encoding="utf-8",
        )
        docker.chmod(0o755)
        self.index_file = self.root / "index.json"

    def run_check(self, index, *arguments, amd64_label=REVISION, arm64_label=REVISION):
        self.index_file.write_text(json.dumps(index), encoding="utf-8")
        env = {
            "PATH": f"{self.stubs}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "HOME": str(self.root),
            "STUB_INDEX": str(self.index_file),
            "STUB_AMD64_DIGEST": AMD64_DIGEST,
            "STUB_ARM64_DIGEST": ARM64_DIGEST,
            "STUB_AMD64_LABEL": amd64_label,
            "STUB_ARM64_LABEL": arm64_label,
        }
        return subprocess.run(
            ["python3", str(SCRIPT), *arguments],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=60,
        )

    def default_args(self, *extra):
        return ["--image", f"{REPO}@{INDEX_DIGEST}", "--revision", REVISION, *extra]

    def platforms(self, *extra):
        return ["--platform", "linux/amd64", "--platform", "linux/arm64", *extra]

    def test_two_platform_index_with_matching_revisions_passes(self):
        index = index_document([
            manifest(AMD64_DIGEST),
            manifest(ARM64_DIGEST, architecture="arm64"),
            manifest(ATTEST_DIGEST, operating_system="unknown", architecture="unknown"),
        ])
        result = self.run_check(index, *self.default_args(), *self.platforms())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"linux/amd64={AMD64_DIGEST}", result.stdout)
        self.assertIn(f"linux/arm64={ARM64_DIGEST}", result.stdout)
        self.assertIn(REVISION, result.stdout)

    def test_missing_platform_is_refused(self):
        index = index_document([manifest(AMD64_DIGEST)])
        result = self.run_check(index, *self.default_args(), *self.platforms())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lacks required platforms: linux/arm64", result.stderr)

    def test_unexpected_platform_is_refused(self):
        index = index_document([
            manifest(AMD64_DIGEST),
            manifest(ARM64_DIGEST, architecture="arm64"),
            manifest("sha256:" + "4" * 64, architecture="arm", variant="v7"),
        ])
        result = self.run_check(index, *self.default_args(), *self.platforms())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected platforms: linux/arm/v7", result.stderr)

    def test_arm64_v8_descriptor_variant_matches_linux_arm64(self):
        index = index_document([
            manifest(AMD64_DIGEST),
            manifest(ARM64_DIGEST, architecture="arm64", variant="v8"),
        ])
        result = self.run_check(index, *self.default_args(), *self.platforms())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"linux/arm64={ARM64_DIGEST}", result.stdout)

    def test_mismatched_revision_label_is_refused(self):
        index = index_document([
            manifest(AMD64_DIGEST),
            manifest(ARM64_DIGEST, architecture="arm64"),
        ])
        result = self.run_check(
            index, *self.default_args(), *self.platforms(), amd64_label=REVISION, arm64_label=OTHER_REVISION
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("linux/arm64 records source revision", result.stderr)

    def test_missing_revision_label_is_refused(self):
        index = index_document([manifest(AMD64_DIGEST), manifest(ARM64_DIGEST, architecture="arm64")])
        result = self.run_check(index, *self.default_args(), *self.platforms(), amd64_label="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no source revision label", result.stderr)

    def test_single_manifest_and_bad_json_are_refused(self):
        single = index_document([], media_type=MANIFEST_MEDIA_TYPE)
        result = self.run_check(single, *self.default_args(), *self.platforms())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not an OCI image index", result.stderr)
        self.index_file.write_text("not json", encoding="utf-8")
        env = {"PATH": f"{self.stubs}{os.pathsep}/usr/bin{os.pathsep}/bin", "STUB_INDEX": str(self.index_file)}
        result = subprocess.run(
            ["python3", str(SCRIPT), *self.default_args(), *self.platforms()],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not valid JSON", result.stderr)

    def test_malformed_arguments_are_refused_with_usage_error(self):
        index = index_document([manifest(AMD64_DIGEST), manifest(ARM64_DIGEST, architecture="arm64")])
        cases = (
            ["--image", REPO, "--revision", REVISION, *self.platforms()],
            ["--image", f"{REPO}@{INDEX_DIGEST}", "--revision", "abc", *self.platforms()],
            ["--image", f"{REPO}@{INDEX_DIGEST}", "--revision", REVISION],
            ["--image", f"{REPO}@{INDEX_DIGEST}", "--revision", REVISION, "--platform", "arm64"],
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                result = self.run_check(index, *arguments)
                self.assertEqual(result.returncode, 2)
                self.assertIn("check-image-index:", result.stderr)

    def test_duplicate_requested_platform_is_recorded_once(self):
        index = index_document([manifest(AMD64_DIGEST), manifest(ARM64_DIGEST, architecture="arm64")])
        result = self.run_check(index, *self.default_args(), *self.platforms("--platform", "linux/amd64"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("linux/amd64="), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
