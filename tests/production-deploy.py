#!/usr/bin/env python3
"""Verify the production deployment path pins and keeps the image digest.

Build first: docker build -t aegis-waf:verification .
Run: python3 tests/production-deploy.py --image aegis-waf:verification

Exercises compose.production.yaml and scripts/deploy-production.sh against
a disposable local registry and Compose project: the production deployment
refuses to start without a digest-pinned AEGIS_IMAGE, a digest-pinned deploy
recreates with the same digest until the operator changes it, and the running
container reports the pinned reference. Removes only its own registry
container, Compose project and volumes on exit.
"""
import argparse
import json
import os
import secrets as pysecrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import NoReturn

import test_networks

ROOT = Path(__file__).resolve().parents[1]
DOCKER_TIMEOUT = 600
LIVEZ_TIMEOUT = 300

# D1: stdlib only.
DEPENDENCIES = []


class FullHelpArgumentParser(argparse.ArgumentParser):
    """B2: any usage error prints the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Verify the digest-pinned production deployment path.",
        epilog=(
            "Examples:\n"
            "  docker build -t aegis-waf:verification .\n"
            "  %(prog)s --image aegis-waf:verification"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--image", required=True,
                        help="locally built Aegis image to push and pin by digest")
    return parser


def run(*args, env=None, cwd=None):
    """Run a command that must succeed; returns the completed process."""
    result = subprocess.run(args, text=True, capture_output=True, env=env,
                            cwd=cwd, timeout=DOCKER_TIMEOUT)
    if result.returncode:
        raise AssertionError(
            f"command failed ({result.returncode}): {' '.join(args[:3])}\n"
            f"{result.stderr}")
    return result


def try_run(*args, cwd=None):
    """Run a best-effort cleanup command; reports failures, never raises."""
    result = subprocess.run(args, text=True, capture_output=True, cwd=cwd,
                            timeout=DOCKER_TIMEOUT)
    if result.returncode:
        print(f"warning: cleanup step failed "
              f"({' '.join(args[:4])}): {result.stderr.strip()}",
              file=sys.stderr)
    return result


def check(condition, message):
    """Assert a named condition; the summary prints every checked name."""
    if not condition:
        raise AssertionError(f"FAILED: {message}")
    print(f"  ok: {message}")


def refuse(env, cwd, expect):
    """Assert the deploy script refuses to start and names the reason."""
    result = subprocess.run(["sh", str(ROOT / "scripts/deploy-production.sh")],
                            text=True, capture_output=True, env=env, cwd=cwd,
                            timeout=DOCKER_TIMEOUT)
    check(result.returncode != 0, f"deploy refuses: {expect}")
    combined = result.stderr + result.stdout
    check(expect in combined, f"refusal names the reason: {expect}")


def start_registry(name):
    """Start a disposable registry on a random loopback port; returns the port."""
    run("docker", "run", "-d", "--rm", "--name", name,
        "-p", "127.0.0.1::5000", "registry:2")
    for _ in range(120):
        result = subprocess.run(["docker", "port", name, "5000"],
                                text=True, capture_output=True,
                                timeout=DOCKER_TIMEOUT)
        mapping = result.stdout.strip()
        if result.returncode == 0 and mapping:
            return int(mapping.rsplit(":", 1)[1])
        time.sleep(0.5)
    raise AssertionError("registry did not publish a port")


def push_pinned(image, registry_port, tag):
    """Push the image to the local registry; returns its digest-pinned reference."""
    ref = f"127.0.0.1:{registry_port}/aegis-waf:{tag}"
    run("docker", "tag", image, ref)
    run("docker", "push", ref)
    result = run("docker", "image", "inspect", "--format",
                 "{{index .RepoDigests 0}}", ref)
    digest_ref = result.stdout.strip()
    check("@sha256:" in digest_ref, f"registry returned a digest reference for {tag}")
    return digest_ref


def bootstrap_secrets(temp):
    """Create fresh bootstrap secrets inside the disposable directory."""
    (temp / "scripts").mkdir()
    (temp / "scripts/bootstrap-secrets.py").write_bytes(
        (ROOT / "scripts/bootstrap-secrets.py").read_bytes())
    run("python3", str(temp / "scripts/bootstrap-secrets.py"), cwd=temp)


def prepare_launcher(temp: Path, network) -> Path:
    """Create a temporary script location whose adjacent Compose file adds the network override."""
    launcher = temp / "launcher"
    (launcher / "scripts").mkdir(parents=True)
    script = launcher / "scripts" / "deploy-production.sh"
    script.symlink_to(ROOT / "scripts" / "deploy-production.sh")
    (launcher / "compose.production.yaml").write_text(
        "include:\n  - path: " + json.dumps(str(ROOT / "compose.production.yaml"))
        + "\n    project_directory: .\n  - " + json.dumps(str(network.path)) + "\n",
        encoding="utf-8")
    return script


def deploy(temp, project, image_ref, extra=()):
    """Run the deploy script with a digest-pinned image from the temp directory."""
    env = dict(os.environ,
               AEGIS_IMAGE=image_ref,
               COMPOSE_PROJECT_NAME=project,
               HTTP_PUBLISH="127.0.0.1:0",
               HTTPS_PUBLISH="127.0.0.1:0",
               MANAGEMENT_PUBLISH="127.0.0.1:0")
    script = temp / "launcher" / "scripts" / "deploy-production.sh"
    network = temp / "network.json"

    def invoke():
        run("sh", str(script), *extra, env=env, cwd=temp)

    return test_networks.retry_on_overlap(
        invoke, lambda: test_networks.rewrite_network_file(network))


def management_port(project):
    """Return the published loopback port of the app's management listener."""
    result = run("docker", "compose", "-p", project, "port", "app", "9090")
    return int(result.stdout.strip().rsplit(":", 1)[1])


def wait_live(port):
    """Wait until the management listener answers /livez; bounded."""
    deadline = time.monotonic() + LIVEZ_TIMEOUT
    last = None
    while time.monotonic() < deadline:
        response = None
        try:
            response = urllib.request.urlopen(
                f"http://127.0.0.1:{port}/livez", timeout=10)
            body = response.read()
            if response.getcode() == 200 and b"alive" in body:
                return
            last = f"status {response.getcode()}"
        except (urllib.error.URLError, OSError) as error:
            last = error
        finally:
            if response is not None:
                response.close()
        time.sleep(1)
    raise AssertionError(f"app did not become live: {last}")


def app_container(project):
    """Return the running app container's ID for the project."""
    result = run("docker", "compose", "-p", project, "ps", "-q", "app")
    return result.stdout.strip()


def main(argv=None):
    """Run the production deployment verification; returns the exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)

    print("Refusal checks (no deployment started):")
    base_env = {k: v for k, v in os.environ.items() if k != "AEGIS_IMAGE"}
    refuse(base_env, ROOT, "AEGIS_IMAGE is not set")
    refuse(dict(base_env, AEGIS_IMAGE="ghcr.io/nextgridit-team/aegis-waf:latest"),
           ROOT, "must be pinned by digest")
    refuse(dict(base_env, AEGIS_IMAGE="ghcr.io/x/y@sha256:abc123"),
           ROOT, "must be pinned by digest")
    compose = subprocess.run(["docker", "compose", "-f",
                              str(ROOT / "compose.production.yaml"), "config"],
                             text=True, capture_output=True, env=base_env,
                             timeout=DOCKER_TIMEOUT)
    check(compose.returncode != 0, "compose refuses to start without AEGIS_IMAGE")
    check("AEGIS_IMAGE" in compose.stderr, "compose names the missing variable")

    registry = "aegis-prodtest-" + pysecrets.token_hex(4)
    project = "aegis-prodtest-" + pysecrets.token_hex(4)
    with tempfile.TemporaryDirectory(prefix="aegis-production-") as temp_name:
        temp = Path(temp_name)
        network = test_networks.ComposeNetwork(project, temp, filename="network.json")

        def cleanup():
            """Remove the deployment project and disposable registry."""
            try_run("docker", "compose", "-p", project, "down", "-v",
                    "--remove-orphans", cwd=temp)
            try_run("docker", "rm", "-f", registry)
            test_networks.cleanup_project(project)

        unregister = test_networks.register_cleanup(cleanup)
        try:
            print("Disposable registry and secrets:")
            port = start_registry(registry)
            bootstrap_secrets(temp)
            prepare_launcher(temp, network)
            pinned = push_pinned(args.image, port, "candidate")

            print("Digest-pinned deployment:")
            deploy(temp, project, pinned, ("--wait",))
            wait_live(management_port(project))
            container = app_container(project)
            requested = run("docker", "inspect", "--format",
                            "{{.Config.Image}}", container).stdout.strip()
            check(requested == pinned,
                  "running container reports the pinned digest reference")
            first = run("docker", "inspect", "--format",
                        "{{.Image}}", container).stdout.strip()

            print("Recreate with the unchanged digest:")
            deploy(temp, project, pinned, ("--force-recreate", "--wait"))
            wait_live(management_port(project))
            container = app_container(project)
            second = run("docker", "inspect", "--format",
                         "{{.Image}}", container).stdout.strip()
            requested = run("docker", "inspect", "--format",
                            "{{.Config.Image}}", container).stdout.strip()
            check(first == second,
                  "recreate runs the same image digest until the operator changes it")
            check(requested == pinned,
                  "recreated container still reports the pinned reference")
        finally:
            unregister()
            cleanup()
    print("PASS: production deployment pins and keeps the image digest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
