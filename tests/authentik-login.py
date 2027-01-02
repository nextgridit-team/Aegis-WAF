#!/usr/bin/env python3
"""Run the real Authentik login test against the fixed official Authentik image.

The harness starts an isolated Docker Compose project on a private internal
network with Aegis, PostgreSQL, Redis, Authentik 2026.11.1 (official server,
worker and proxy outpost images), a TLS front proxy and two fixture
applications. It creates synthetic accounts, groups, clients and secrets for
the run, configures Aegis, then drives real OIDC sign-ins for both setups in
docs/authentik.md.

The Authentik image is large, so this is a manual or nightly check, not a
required merge gate. It removes every container, network, volume and temporary
file it creates. Exit status is 0 only when every check passes.
"""
import argparse
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import NoReturn

import authentik_login_lib as lib

DEPENDENCIES = []


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Print full help for any usage error."""

    def error(self, message: str) -> NoReturn:
        """Print the error and full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def utcnow() -> str:
    """Return the current UTC time in ISO 8601 form."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Run Aegis behind a real Authentik 2026.11.1 on an isolated network.",
        epilog=("Examples:\n"
                "  docker build -t aegis-waf:authentik-verification .\n"
                "  python3 tests/authentik-login.py --no-build\n"
                "  python3 tests/authentik-login.py --report /tmp/authentik-report.json\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default="aegis-waf:authentik-verification",
                        help="Aegis image tag to build or reuse")
    parser.add_argument("--no-build", action="store_true",
                        help="skip the image build and use the existing --image")
    parser.add_argument("--report", default="",
                        help="write the JSON report to this path")
    return parser


def require_tools() -> None:
    """Fail early when Docker or OpenSSL is unavailable on this host."""
    missing = [tool for tool in ("docker", "openssl") if shutil.which(tool) is None]
    if missing:
        raise RuntimeError("required tools are missing: " + ", ".join(missing))


def write_report(path: str, report: dict[str, object]) -> None:
    """Write the JSON report to the requested path, creating parents."""
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def run_phases(project: str, override: str, out_dir: Path,
               report: dict[str, object]) -> None:
    """Start the stack, provision it, run both setups and collect the report."""
    lib.start_stack(project, override)
    lib.run_driver(project, override, "provision")
    token = lib.read_outpost_token(out_dir)
    lib.start_outpost(project, override, token)
    lib.run_driver(project, override, "test")
    data = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    names = data.get("checks")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise RuntimeError("driver report did not contain a check list")
    report["checks"] = names
    report["passed"] = len(names)
    report["ok"] = True


def run_harness(args: argparse.Namespace, report: dict[str, object]) -> int:
    """Run one complete harness invocation and return its exit code."""
    project = "aegis-authentik-" + secrets.token_hex(4)
    temp: Path | None = None
    override = ""
    try:
        require_tools()
        temp = Path(tempfile.mkdtemp(prefix="aegis-authentik-"))
        temp.chmod(0o755)
        root = Path(__file__).resolve().parents[1]
        if args.no_build:
            lib.check_image_present(args.image)
        else:
            lib.build_image(args.image, root)
        override, out_dir = lib.prepare_runtime(temp, args.image, project)
        run_phases(project, override, out_dir, report)
        return 0
    except (AssertionError, RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        report["ok"] = False
        report["error"] = str(error)
        print(f"error: {error}", file=sys.stderr)
        return 1
    finally:
        if temp is not None:
            lib.cleanup_project(project, override, temp)


def main(argv: list[str] | None = None) -> int:
    """Run the harness CLI and return the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    report: dict[str, object] = {
        "harness": "authentik login", "authentik_version": lib.AUTHENTIK_VERSION,
        "image": args.image, "started_at": utcnow(), "checks": [], "passed": 0, "ok": False,
    }
    code = run_harness(args, report)
    report["finished_at"] = utcnow()
    try:
        write_report(args.report, report)
    except OSError as error:
        print(f"error: cannot write report: {error}", file=sys.stderr)
        code = 1
    print(f"authentik login: {'passed' if code == 0 else 'failed'} "
          f"({report['passed']} checks)", flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
