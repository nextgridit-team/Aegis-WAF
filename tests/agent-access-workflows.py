#!/usr/bin/env python3
"""MCP-only agent management workflow suite (issue #1391).

Each scenario boots an isolated Compose stack (Aegis, PostgreSQL and the
synthetic echo sample application) on random localhost ports, prepares its
fixtures through the administrator API (the console-only bootstrap: agent
access, source address object and keys), and then drives the product through
the documented MCP tools only, as a scripted reference agent. The certificate
scenario adds the local Pebble ACME test authority inside the stack network.
Fixtures use example.com hostnames, documentation IP ranges and a private test
CA; no production traffic, public CA, DNS provider or real credential is used.

Scenarios:
  blocked-request               Investigate a blocked request (workspace-wide read and evidence key).
  false-positive-tune-rollback  Tune and verify a false positive, then roll back (workspace-wide enforce key).
  application-create            Create an application over MCP (workspace-wide configuration key).
  certificate-issue-renew       Issue and renew a certificate with the local Pebble CA (certificates key).
  single-application-key        Single-application scope, shared-policy boundary and refusals.
  multi-application-key         Two-application scope, its shared policy and out-of-scope refusals.
  tighten-only-key              Tighten-only edits and bounded blocks within caps, loosening refused.
  receipt-and-evidence-boundary Failed simulation, missing receipt and missing evidence.

Usage:
  python3 tests/agent-access-workflows.py --list
  python3 tests/agent-access-workflows.py --all --out /tmp/aegis-agent-access
  python3 tests/agent-access-workflows.py --scenario blocked-request --image aegis-waf:local
"""

import argparse
import json
import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_access import (lib, scenario_application_create, scenario_blocked_request,
    scenario_certificate, scenario_false_positive, scenario_multi_application,
    scenario_receipt_evidence, scenario_single_application, scenario_tighten_only)

SCENARIOS = [
    ("blocked-request", scenario_blocked_request),
    ("false-positive-tune-rollback", scenario_false_positive),
    ("application-create", scenario_application_create),
    ("certificate-issue-renew", scenario_certificate),
    ("single-application-key", scenario_single_application),
    ("multi-application-key", scenario_multi_application),
    ("tighten-only-key", scenario_tighten_only),
    ("receipt-and-evidence-boundary", scenario_receipt_evidence),
]


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run the MCP-only agent management workflow suite over isolated Aegis-WAF stacks.",
        epilog="Examples: --list; --all --out /tmp/aegis-agent-access; "
            "--scenario blocked-request --image aegis-waf:local",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    parser.add_argument("--all", action="store_true", help="run every scenario")
    parser.add_argument("--scenario", action="append", choices=[name for name, _ in SCENARIOS],
        help="run one scenario (repeatable)")
    parser.add_argument("--image", help="existing Aegis image to use (skips the build)")
    parser.add_argument("--out", help="directory for <scenario>.json and summary files")
    parser.add_argument("--state-dir", help="reuse one existing stack (single scenario only)")
    parser.add_argument("--keep-state", action="store_true",
        help="keep the booted stack after running")
    return parser


def build_image():
    token = secrets.token_hex(4)
    image = f"aegis-agent-access:{token}"
    print(f"building {image} from the checkout", file=sys.stderr, flush=True)
    lib.drill.host_command("docker", "build", "-t", image, str(lib.drill.ROOT))
    return image


def run_scenario(name, module, image, args):
    state_dir = Path(args.state_dir or tempfile.mkdtemp(prefix=f"aegis-agent-access-{name}-"))
    booted = args.state_dir is None
    stack_class = getattr(module, "STACK_CLASS", lib.Stack)
    stack = stack_class.boot(state_dir, image) if booted else lib.drill.Stack.load(state_dir)
    ctx = lib.Context(stack)
    try:
        try:
            module.run(ctx)
            result = lib.build_record(module, ctx)
        except Exception as error:  # one scenario failure must not abort the rest
            result = lib.failed_result(module, f"{type(error).__name__}: {error}", ctx)
        return result
    finally:
        if booted:
            keep = stack.state["state_dir"] if args.keep_state else ""
            stack.teardown(keep_state_dir=keep)
        else:
            print(f"reused stack state kept at {state_dir}", file=sys.stderr)


def write_results(out_dir, results):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for result in results:
        (out / f"{result['scenario']}.json").write_text(json.dumps(result, indent=2) + "\n")
    summary = lib.summarize(results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (out / "summary.md").write_text(lib.format_summary(summary) + "\n")


def choose_image(args):
    if args.image or args.state_dir:
        return args.image, None
    built = build_image()
    return built, built


def run_chosen(chosen, image, args):
    results = []
    for name, module in chosen:
        print(f"running {name} …", file=sys.stderr, flush=True)
        result = run_scenario(name, module, image, args)
        results.append(result)
        print(f"{name}: {result['outcome']} calls={result['tool_calls']} "
            f"bytes={result['mcp_bytes']}", file=sys.stderr, flush=True)
    return results


def report(args, results):
    summary = lib.summarize(results)
    if args.out:
        write_results(args.out, results)
    print(lib.format_summary(summary))
    failed = [result for result in results
        if str(result.get("outcome", "")).startswith("failed:")]
    return 1 if failed else 0


def run_selected(args):
    chosen = [(name, module) for name, module in SCENARIOS
        if not args.scenario or name in args.scenario]
    image, built = choose_image(args)
    results = []
    try:
        results = run_chosen(chosen, image, args)
    finally:
        if built:
            lib.drill.try_host_command("docker", "image", "rm", built)
    return report(args, results)


def main():
    if len(sys.argv) == 1:
        build_parser().print_help()
        return 0
    parser = build_parser()
    args = parser.parse_args()
    if args.list:
        for name, module in SCENARIOS:
            print(f"{name}: {module.TITLE}")
        return 0
    if not args.scenario and not args.all:
        parser.print_help()
        return 0
    if args.state_dir and len(args.scenario or []) != 1:
        parser.error("--state-dir requires exactly one --scenario")
    return run_selected(args)


if __name__ == "__main__":
    raise SystemExit(main())
