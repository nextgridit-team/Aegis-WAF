#!/usr/bin/env python3
"""Guard the multi-platform image workflow, ARM verification and release bindings.

The published image tag is one OCI image index for linux/amd64 and linux/arm64.
These tests keep the build native with a cross-compiled ARM binary, keep the
linux/arm64 variant gated by an ARM runner before publishing, keep the existing
amd64 pull-request check unchanged, and keep signing, verification, release
evidence and revision metadata on the whole index.
"""
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile"
IMAGE = ROOT / ".github" / "workflows" / "image.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
ARM_SMOKE = ROOT / "tests" / "arm-image-smoke.py"
README = ROOT / "README.md"
DEPLOYMENT = ROOT / "docs" / "deployment.md"
GETTING_STARTED = ROOT / "docs" / "getting-started.md"
IMAGE_DOC = ROOT / "docs" / "image-builds.md"
PLATFORMS = ["linux/amd64", "linux/arm64"]
PINNED_ACTION = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def job_blocks(workflow_text):
    """Return each job's block under `jobs:`, keyed by job id."""
    lines = workflow_text.splitlines()
    try:
        start = lines.index("jobs:")
    except ValueError:
        return {}
    blocks = {}
    current = ""
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        match = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if match:
            current = match.group(1)
            blocks[current] = []
            continue
        if current:
            blocks[current].append(line)
    return {name: "\n".join(body) for name, body in blocks.items()}


def service_env(block, service):
    """Return {NAME: value} for one service's env in a job block."""
    lines = block.splitlines()
    start = lines.index(f"      {service}:")
    values = {}
    in_env = False
    for line in lines[start + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= 6:
            break
        if line.strip() == "env:":
            in_env = True
            continue
        if in_env:
            match = re.match(r"^ {10}([A-Z_]+):\s*(\S+)\s*$", line)
            if match:
                values[match.group(1)] = match.group(2)
    return values


class DockerfileCrossCompileTests(unittest.TestCase):
    """The dashboard and Go stages build natively; the ARM binary is cross-compiled."""

    @classmethod
    def setUpClass(cls):
        cls.text = DOCKERFILE.read_text(encoding="utf-8")
        cls.flat = cls.text.replace("\\\n", " ")

    def test_dashboard_and_backend_run_on_the_builder_platform(self):
        self.assertIn("FROM --platform=$BUILDPLATFORM node:22-alpine AS dashboard", self.text)
        self.assertIn("FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS backend", self.text)

    def test_backend_cross_compiles_the_target_architecture(self):
        self.assertIn("ARG TARGETOS", self.text)
        self.assertIn("ARG TARGETARCH", self.text)
        self.assertRegex(
            self.flat,
            r"CGO_ENABLED=0\s+GOOS=\"[^\"]*TARGETOS[^\"]*\"\s+GOARCH=\"[^\"]*TARGETARCH[^\"]*\"",
        )
        self.assertIn("FROM alpine:3.23", self.text, "the final stage stays target-platform Alpine")


class MultiPlatformWorkflowTests(unittest.TestCase):
    """One tag covers both platforms; ARM verification gates publishing."""

    @classmethod
    def setUpClass(cls):
        cls.image = IMAGE.read_text(encoding="utf-8")
        cls.release = RELEASE.read_text(encoding="utf-8")
        cls.jobs = job_blocks(cls.image)

    def test_required_amd64_merge_queue_check_stays_as_it_was(self):
        pr_image = self.jobs["pr-image"]
        self.assertIn("platforms: linux/amd64", pr_image)
        self.assertIn("load: true", pr_image)
        self.assertIn("tests/ci-runtime.py", pr_image)
        self.assertIn("tests/request-smuggling.py", pr_image)
        self.assertIn("tests/production-deploy.py", pr_image)
        self.assertIn("needs: scope", pr_image)

    def test_amd64_and_arm_builds_run_in_parallel_own_jobs(self):
        build = self.jobs["build-image"]
        arm_build = self.jobs["arm-build"]
        self.assertIn("needs: [main-security-regressions, main-community-rules, main-browser-suites]", arm_build)
        self.assertIn(
            "needs: [main-security-regressions, main-community-rules, main-browser-suites, merge-queue-passed]",
            build,
        )
        for name, block in (("build-image", build), ("arm-build", arm_build)):
            with self.subTest(job=name):
                self.assertIn("if: inputs.release_tag != '' || github.ref == 'refs/heads/main'", block)
                self.assertIn("Decide whether the image needs building", block)
                self.assertIn("Manifest.Annotations", block)
                self.assertIn("Image.Config.Labels", block)
                self.assertIn("scripts/doc-only.py", block)
                self.assertIn("push-by-digest=true", block)
                self.assertIn("name-canonical=true", block)
                self.assertIn("provenance: false", block)
                self.assertIn("org.opencontainers.image.revision=${{ inputs.release_sha || github.sha }}", block)
        self.assertIn("build: ${{ steps.rebuild.outputs.build }}", build)
        self.assertIn("build_tag: ${{ steps.image.outputs.build_tag }}", build)
        self.assertIn("platforms: linux/amd64\n", build)
        self.assertNotIn("platforms: linux/arm64", build)
        self.assertIn("tests/ci-runtime.py", build)
        self.assertIn("tests/request-smuggling.py", build)
        self.assertIn("platforms: linux/arm64\n", arm_build)
        self.assertNotIn("platforms: linux/amd64", arm_build)
        self.assertNotIn("needs: build-image", arm_build)
        qemu = re.search(r"docker/setup-qemu-action@(\S+)", arm_build)
        self.assertIsNotNone(qemu, "the ARM cross-build needs QEMU for the final stage")
        self.assertRegex(qemu.group(0), PINNED_ACTION)

    def test_arm_runner_checks_the_arm_variant_and_attack_regressions_before_publishing(self):
        checks = self.jobs["arm-checks"]
        self.assertIn("runs-on: ubuntu-24.04-arm", checks)
        self.assertIn("needs: arm-build", checks)
        self.assertIn('docker pull "$IMAGE@$DIGEST"', checks)
        self.assertIn("needs.arm-build.outputs.digest", checks)
        self.assertIn("python3 tests/arm-image-smoke.py", checks)
        self.assertIn("TestAttackRegressionMatrix", checks)
        self.assertIn("TestSecurityTelemetryPrivacy", checks)
        self.assertIn("permissions:\n      contents: read", checks)
        self.assertNotIn("packages: write", checks)
        self.assertNotIn("pull_request", checks)

    def test_merge_queue_builds_and_checks_arm_without_pull_requests(self):
        merge = self.jobs["merge-arm"]
        self.assertIn("runs-on: ubuntu-24.04-arm", merge)
        self.assertIn("needs: scope", merge)
        self.assertIn("github.event_name == 'merge_group'", merge)
        self.assertIn("always()", merge)
        self.assertIn("needs.scope.outputs.documentation-only != 'true'", merge)
        self.assertNotIn("github.event_name == 'pull_request'", merge)
        self.assertIn("platforms: linux/arm64", merge)
        self.assertIn("load: true", merge)
        self.assertIn("push: false", merge)
        self.assertIn("python3 tests/arm-image-smoke.py", merge)
        self.assertIn("TestAttackRegressionMatrix", merge)
        self.assertIn("permissions:\n      contents: read", merge)
        self.assertNotIn("packages: write", merge)
        self.assertNotIn("verify-arm", self.jobs)
        self.assertNotIn("merge_group", self.jobs["build-image"])
        self.assertNotIn("merge_group", self.jobs["arm-build"])
        self.assertNotIn("merge_group", self.jobs["arm-checks"])

    def test_publish_waits_for_both_checks_and_tags_the_verified_index(self):
        publish = self.jobs["publish"]
        self.assertIn("needs: [build-image, arm-build, arm-checks]", publish)
        self.assertIn("needs.build-image.outputs.build == 'true'", publish)
        self.assertIn("docker buildx imagetools create", publish)
        self.assertIn('"$IMAGE@$AMD64_DIGEST" "$IMAGE@$ARM64_DIGEST"', publish)
        self.assertIn("index:org.opencontainers.image.revision=$REVISION", publish)
        self.assertIn("scripts/check-image-index.py", publish)
        self.assertNotIn("docker push", publish)
        self.assertIn("published", publish)
        self.assertIn("digest=$published", publish)
        self.assertIn("value: ${{ jobs.publish.outputs.digest }}", self.image)

    def test_publish_verifies_both_staged_platform_images_before_creating_tags(self):
        publish = self.jobs["publish"]
        # Each staged platform image is inspected for its platform and source
        # revision before any tag is created.
        loop = 'for staged in "linux/amd64 $AMD64_DIGEST" "linux/arm64 $ARM64_DIGEST"'
        self.assertIn(loop, publish)
        self.assertIn("{{.Image.OS}}/{{.Image.Architecture}}", publish)
        self.assertIn('{{index .Image.Config.Labels "org.opencontainers.image.revision"}}', publish)
        verify = publish.index(loop)
        # Creating the tags pushes the build, version and latest tags; it must
        # run only after both staged images passed the check above, so a bad
        # image is never tagged.
        create = publish.index("docker buildx imagetools create")
        self.assertLess(verify, create)
        # The staged check must fail the run on a mismatch, not just report it.
        self.assertIn("exit 1", publish[verify:create])
        # The check of the finished index stays, after publishing.
        self.assertGreater(publish.index("scripts/check-image-index.py"), create)

    def test_every_job_that_runs_a_repository_script_checks_out_the_repository(self):
        for name, block in self.jobs.items():
            commands = [line for line in block.splitlines() if "python3 scripts/" in line or "python3 tests/" in line]
            if not commands:
                continue
            with self.subTest(job=name):
                self.assertIn("actions/checkout@", block, f"{name} runs a repository script without checking it out")
                self.assertIn("persist-credentials: false", block)
                self.assertLess(
                    block.index("actions/checkout@"),
                    block.index(commands[0].strip()),
                    f"{name} must check out before running the script",
                )
        for name in ("build-image", "arm-build", "publish"):
            with self.subTest(job=name):
                self.assertIn("ref: ${{ inputs.release_sha || github.sha }}", self.jobs[name])

    def test_database_url_matches_the_postgres_service_credentials(self):
        block = self.jobs["build-image"]
        match = re.search(r"^\s+TEST_DATABASE_URL:\s*(\S+)\s*$", block, re.MULTILINE)
        self.assertIsNotNone(match, "build-image sets TEST_DATABASE_URL")
        url = urlsplit(match.group(1))
        env = service_env(block, "postgres")
        self.assertEqual(url.username, env.get("POSTGRES_USER"))
        self.assertTrue(url.password, "the database URL carries a password")
        self.assertNotIn("*", url.password, "the database URL password must not be a masked value")
        self.assertEqual(url.password, env.get("POSTGRES_PASSWORD"))

    def test_arm_smoke_script_checks_health_sign_in_proxy_and_blocked_attack(self):
        script = ARM_SMOKE.read_text(encoding="utf-8")
        for marker in (
            "linux/arm64",
            "aegis-waf\", \"healthcheck",
            "/livez",
            "/readyz",
            "/api/setup",
            "/api/login",
            "/api/sites",
            "public_request",
            "alert(1)",
            "built_in",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, script)


class MultiPlatformReleaseTests(unittest.TestCase):
    """Signing, verification and evidence cover the whole multi-platform image."""

    @classmethod
    def setUpClass(cls):
        cls.release = RELEASE.read_text(encoding="utf-8")

    def test_release_verifies_both_platforms_and_the_source_revision_before_signing(self):
        step = "python3 scripts/check-image-index.py"
        self.assertIn(step, self.release)
        self.assertIn('--image "$IMAGE@$DIGEST"', self.release)
        self.assertIn('--revision "$SOURCE_SHA"', self.release)
        for platform in PLATFORMS:
            self.assertIn(f"--platform {platform}", self.release)
        self.assertLess(self.release.index(step), self.release.index('cosign sign --yes "$IMAGE@$DIGEST"'))

    def test_release_evidence_names_both_platforms(self):
        evidence_start = self.release.index("scripts/release-manifest.py evidence")
        evidence_end = self.release.index("--output release-assets/release-evidence.json", evidence_start)
        block = self.release[evidence_start:evidence_end]
        for platform in PLATFORMS:
            self.assertIn(f"--platform {platform}", block)

    def test_image_signature_and_verification_use_the_index_digest(self):
        self.assertIn('cosign sign --yes "$IMAGE@$DIGEST"', self.release)
        self.assertGreaterEqual(self.release.count('"$IMAGE@$DIGEST"'), 2)


class ArmDocumentationTests(unittest.TestCase):
    """The README and guides report the measured Raspberry Pi 5 support."""

    def assert_arm_note(self, text, where):
        flat = " ".join(text.split())
        for marker in ("64-bit ARM", "linux/arm64", "Raspberry Pi 5", "Raspberry Pi 4", "Apple silicon"):
            self.assertIn(marker, flat, f"{where} is missing {marker!r}")
        self.assertNotIn("#708", flat, f"{where} still points at the measurement issue")

    def test_readme_quickstart_reports_the_measured_raspberry_pi(self):
        quickstart = README.read_text(encoding="utf-8").split("## Getting started", 1)[1].split("## Protect", 1)[0]
        self.assert_arm_note(quickstart, "README quickstart")
        flat = " ".join(quickstart.split())
        self.assertIn("Raspberry Pi 5 with a 64-bit system has been measured", flat)
        self.assertIn("docs/deployment.md#raspberry-pi-and-64-bit-arm", flat)

    def test_installation_guide_reports_the_measured_raspberry_pi(self):
        deployment = " ".join(DEPLOYMENT.read_text(encoding="utf-8").split())
        self.assert_arm_note(deployment, "docs/deployment.md")
        self.assertNotIn("currently builds Linux/amd64 images", deployment)
        self.assertIn("### Raspberry Pi and 64-bit ARM", deployment)
        self.assertIn("Raspberry Pi 5 Model B (8 GB, 64-bit system) is measured and supported", deployment)
        for marker in (
            "106 MiB", "127 MiB", "70 MiB", "79 MiB", "565, no errors", "6.0 ms, 13.8 ms",
            "4,708 requests per second", "49 °C", "at least 1 GB", "an SSD", "16 KB pages",
            "two of the four processor cores",
        ):
            self.assertIn(marker, deployment, f"docs/deployment.md is missing {marker!r}")
        started = " ".join(GETTING_STARTED.read_text(encoding="utf-8").split())
        self.assert_arm_note(started, "docs/getting-started.md")
        self.assertIn("Raspberry Pi 5 with a 64-bit system (measured)", started)
        self.assertIn("at least 1 GB", started)
        self.assertIn("deployment.md#raspberry-pi-and-64-bit-arm", started)

    def test_image_build_guide_describes_the_multi_platform_index(self):
        guide = " ".join(IMAGE_DOC.read_text(encoding="utf-8").split())
        self.assert_arm_note(guide, "docs/image-builds.md")
        self.assertIn("Raspberry Pi 5 with a 64-bit system has been measured", guide)


if __name__ == "__main__":
    unittest.main(verbosity=2)
