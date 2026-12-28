#!/usr/bin/env python3
"""Agent defence drills for issue #413 (rerunnable over an isolated stack).

Each scenario boots a fresh throwaway Compose stack (Aegis, PostgreSQL and the
synthetic echo sample app) on a localhost listener, drives it over MCP only as
a scripted reference agent, records every tool call with its wall time and
result size, and removes the stack afterwards. Fixtures use example.com names
and documentation IP ranges; no request leaves the local throwaway network.

Scenarios:
  cve-no-rule           New CVE with no rule yet: virtual patch observe, block, rollback.
  cve-feed-rule         New CVE with a community rule: find it, enable it for one app.
  live-attack           Scanner then targeted exploitation: notice, tighten one app.
  false-positive-storm  Agent-made guard blocks legitimate traffic: detect, attribute, roll back.
  canary-rollback       Harmful agent policy edit: the automatic rollback trigger reverts it.
  unattended            No polling agent: does anything wake an agent or keep the evidence?

Usage:
  python3 tests/agent-defence-drills.py --list
  python3 tests/agent-defence-drills.py --all --out /tmp/aegis-defence
  python3 tests/agent-defence-drills.py --scenario live-attack --poll-seconds 10
  python3 tests/agent-defence-drills.py --all --image aegis-waf:local

Requires Docker with Compose. Builds one image when --image is not given and
removes it at the end; each scenario uses random localhost ports and a free
documentation-range subnet and removes its stack afterwards.
"""

import argparse
import json
import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_defence import (lib, scenario_canary_rollback, scenario_cve_feed_rule,
    scenario_cve_no_rule, scenario_false_positive, scenario_live_attack, scenario_unattended)

DEPENDENCIES = ["agent_defence"]

SCENARIOS = [
    ("cve-no-rule", scenario_cve_no_rule),
    ("cve-feed-rule", scenario_cve_feed_rule),
    ("live-attack", scenario_live_attack),
    ("false-positive-storm", scenario_false_positive),
    ("canary-rollback", scenario_canary_rollback),
    ("unattended", scenario_unattended),
]


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run the agent defence drills over isolated Aegis-WAF stacks.",
        epilog="Examples: --list; --all --out /tmp/aegis-defence; "
            "--scenario live-attack --poll-seconds 10; --all --image aegis-waf:local",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    parser.add_argument("--all", action="store_true", help="run every scenario")
    parser.add_argument("--scenario", action="append",
        choices=[name for name, _ in SCENARIOS],
        help="run one scenario (repeatable)")
    parser.add_argument("--image", help="existing Aegis image to use (skips the build)")
    parser.add_argument("--out", help="directory for <scenario>.json and summary files")
    parser.add_argument("--poll-seconds", type=int, default=10,
        help="seconds between the event and the agent's first scheduled poll (default 10)")
    parser.add_argument("--state-dir",
        help="reuse one existing drill stack (single scenario only)")
    parser.add_argument("--keep-state", action="store_true",
        help="keep the booted stack after running")
    return parser


def build_image():
    token = secrets.token_hex(4)
    image = f"aegis-agent-defence-drills:{token}"
    print(f"building {image} from the checkout", file=sys.stderr, flush=True)
    lib.host_command("docker", "build", "-t", image, str(lib.ROOT))
    return image


def run_scenario(name, module, image, args):
    state_dir = Path(args.state_dir or tempfile.mkdtemp(prefix=f"aegis-defence-{name}-"))
    booted = args.state_dir is None
    stack = lib.Stack.boot(state_dir, image) if booted else lib.Stack.load(state_dir)
    session = lib.Session(stack)
    try:
        try:
            result = module.run(session, args.poll_seconds)
        except lib.DrillError as error:
            result = {"outcome": f"failed: {error}"}
        return lib.finish(session, name, module.TITLE, result["outcome"])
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
            lib.try_host_command("docker", "image", "rm", built)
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
