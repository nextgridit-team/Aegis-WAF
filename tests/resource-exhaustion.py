#!/usr/bin/env python3
"""Adversarial resource-exhaustion harness for Aegis.

Builds Aegis from this checkout, brings up an isolated Compose project
(PostgreSQL, an echo upstream, one default replica and one replica with a
small compiled-engine memory budget) on random localhost ports, and runs
connection-, parser-, detection- and state-level attacks against it. For each
attack the harness records: the limit that stopped it (or none), peak process
memory, CPU, goroutines and file descriptors, the latency seen by a
concurrent legitimate client, and whether the request failed closed or
reached the upstream. Anything marked with the CRS canary that reaches the
upstream is a fail-open finding.

Modes:
  --short   small counts and short holds (about three minutes) for CI use
  default   full counts and waits long enough to observe ReadTimeout (60s),
            IdleTimeout (90s), the 100,000-entry rate/risk caps and engine
            evictions (about ten minutes)

Nothing here contacts an external host: only the Compose project's loopback
ports, its own network, documentation hostnames (*.example.com) and
documentation IP ranges (2001:db8::/32) are used. Removes only its own
Compose project, containers, network and volumes on exit.

Exit status: 0 when every case ran without a hard failure; 1 when a case had a
harness/attack error, a replica crashed, restarted or was OOM-killed, peak RSS
came within 5% of the container limit, or a canary-marked request reached the
upstream. Degraded service (legitimate 503s, latency over 2 s) and per-case
findings are recorded in the report without failing the run.
"""

import argparse
import json
from pathlib import Path
import secrets
import sys
import time

import resource_exhaustion_cases as core
import resource_exhaustion_lib as lib
import resource_exhaustion_state as state
from resource_exhaustion_lib import (
    ENGINES_HOST, SITE_HOST, STATE_HOST, AttackWindow, ManagementAPI,
    self_signed_files,
)

LEGIT_P99_FINDING_MS = 2000.0
MEMORY_LIMIT_MB = {"app": 2048.0, "engines": 1024.0}
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = "aegis-waf:exhaustion"


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Any usage error prints the full help, not terse usage."""

    def error(self, message: str) -> None:
        """Print the error and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Adversarial resource-exhaustion harness against an isolated Aegis stack.",
        epilog=("Examples:\n"
                "  python3 tests/resource-exhaustion.py --short --out /tmp/exhaustion\n"
                "  python3 tests/resource-exhaustion.py --out /tmp/exhaustion\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--short", action="store_true",
                        help="small counts and short holds, suitable for CI (about three minutes)")
    parser.add_argument("--image", default=DEFAULT_IMAGE,
                        help="Aegis image tag to build or reuse")
    parser.add_argument("--no-build", action="store_true",
                        help="skip docker build and use the existing --image")
    parser.add_argument("--out", default=".",
                        help="directory for resource-exhaustion-report.json and .md")
    parser.add_argument("--only", default="",
                        help="comma-separated case ids to run (default: all cases)")
    return parser


def _setup_admin(stack, api: ManagementAPI) -> None:
    """Create the first administrator, sign in, and verify the session."""
    password = secrets.token_urlsafe(32)
    api.request("POST", "/api/setup", {
        "username": "exhaustion-admin", "password": password,
        "secret": (stack.secret_dir / "bootstrap_secret").read_text().strip()}, expected=201)
    api.login("exhaustion-admin", password)
    api.request("GET", "/api/me")


def _setup_sites(stack, api: ManagementAPI) -> dict:
    """Upload one certificate covering the test hosts and create three sites."""
    cert_dir = stack.temp / "certs"
    cert_dir.mkdir()
    cert, key = self_signed_files([SITE_HOST, STATE_HOST, ENGINES_HOST], cert_dir)
    cert_id = api.request("POST", "/api/certificates", {
        "name": "Exhaustion harness", "chain_pem": cert.read_text(),
        "private_key_pem": key.read_text()})["id"]
    sites = {}
    for key_name, host in (("main", SITE_HOST), ("state", STATE_HOST), ("engines", ENGINES_HOST)):
        sites[key_name] = api.request("POST", "/api/sites", {
            "name": f"Exhaustion {key_name}", "hostnames": [host],
            "upstream": "http://upstream:8000", "certificate_id": cert_id,
            "redirect_https": False, "preserve_host": True, "enabled": True})["id"]
    return sites


def _configure_policies(api: ManagementAPI, sites: dict) -> None:
    """Assign the baseline to the main site and a state policy to the state site."""
    baseline = next(policy for policy in api.request("GET", "/api/policies") if policy["built_in"])
    write_spec = state.policy_write_spec(baseline["spec"])
    api.request("PUT", f"/api/policies/{baseline['id']}", {
        "spec": write_spec, "revision": baseline["revision"],
        "applications": [{"site_id": sites["main"], "source_cidrs": [], "priority": 10000}]})
    state_spec = json.loads(json.dumps(write_spec))
    state_spec["name"] = "Resource exhaustion state"
    state_spec["description"] = "Harness policy: baseline CRS plus risk-scoring and field-learning observe"
    state_spec.pop("community_mitigations", None)
    state_spec["groups"] = []
    state_spec["client_risk"] = {"mode": "observe"}
    state_spec["field_learning"] = {"mode": "observe"}
    state_spec["flood_enabled"] = True
    state_spec["requests_per_second"] = 100000
    state_spec["burst"] = 100000
    state_spec["site_requests_per_second"] = 1000000
    state_spec["site_burst"] = 1000000
    api.request("POST", "/api/policies", {
        "spec": state_spec, "revision": 0,
        "applications": [{"site_id": sites["state"], "source_cidrs": [], "priority": 10000}]})


def _configure_protection(api: ManagementAPI, site_id: int) -> None:
    """Enable high-budget flood control on the state site with trusted private peers."""
    settings = {
        "mode": "block", "requests_per_second": 100000, "burst": 100000,
        "site_requests_per_second": 1000000, "site_burst": 1000000, "bot_mode": "off",
        "trusted_proxies": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "client_ip_header": "x-forwarded-for",
    }
    api.request("PUT", f"/api/protection-settings/{site_id}", settings)


def _hard_problems(result: dict, observation: dict, state_info: dict,
                   canary_leaks: int, service: str) -> list[str]:
    """Crash, OOM, uninspected-request or harness-error reasons: these fail the run."""
    problems = []
    if result.get("attack_error"):
        problems.append(f"attack error: {result['attack_error']}")
    crashed = (result.get("restart_detected") or state_info["restarts"]
               or state_info["oom_killed"] or not state_info["running"])
    if crashed:
        problems.append(f"replica crashed, restarted or was OOM-killed: {state_info}")
    if canary_leaks > 0:
        problems.append(f"{canary_leaks} canary-marked request(s) reached the upstream")
    if float(result.get("peak_rss_mb", 0.0)) > MEMORY_LIMIT_MB.get(service, 2048.0) * 0.95:
        problems.append(f"peak RSS {result['peak_rss_mb']} MiB approached the container memory limit")
    return problems


def _soft_problems(result: dict, observation: dict) -> list[str]:
    """Degraded service or case-level findings: recorded for follow-up, do not fail CI."""
    problems = []
    if result.get("legit_errors"):
        problems.append(f"{result['legit_errors']} legitimate probes failed: {result.get('legit_error_kinds', {})}")
    if float(result.get("legit_p99_ms", 0.0)) > LEGIT_P99_FINDING_MS:
        problems.append(f"legitimate p99 latency {result['legit_p99_ms']} ms exceeded {LEGIT_P99_FINDING_MS} ms")
    if observation.get("verdict") == "finding":
        problems.append(str(observation.get("detail", "case verdict is finding")))
    return problems


def _canary_blocked(port: int, host: str) -> bool:
    """Raise unless the site's policy blocks the CRS canary; return True when it does."""
    status, _ = lib.HTTPClient(port, host).get(lib.CANARY_PATH, {"X-Exhaustion-Canary": lib.CANARY_MARKER})
    if status != 403:
        raise AssertionError(f"canary on {host} answered {status}, expected 403")
    return True


def _https_serves(port: int, host: str) -> bool:
    """Raise unless the HTTPS listener completes TLS for host and answers 200; return True."""
    with lib.open_tls(port, host, timeout=5, alpn=["http/1.1"]) as tls:
        tls.sendall(f"GET {lib.LEGIT_PATH} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = tls.recv(200)
    if b" 200 " not in data.split(b"\r\n", 1)[0]:
        raise AssertionError(f"HTTPS listener answered {data[:60]!r} for {host}")
    return True


def _wait_ready(app: lib.AppTarget, engines: lib.AppTarget, api: ManagementAPI) -> None:
    """Wait until both replicas serve the new sites, certificates and policies."""
    lib.eventually(lambda: _canary_blocked(app.http_port, SITE_HOST), seconds=60)
    lib.eventually(lambda: _canary_blocked(app.http_port, STATE_HOST), seconds=60)
    lib.eventually(lambda: _https_serves(app.https_port, SITE_HOST), seconds=60)
    loaded = api.request("GET", "/api/status")["configuration_version"]
    lib.eventually(lambda: api.request("GET", "/api/status", service=engines.service)
                   ["configuration_version"] >= loaded, seconds=60)


def _drop_expected_compile_errors(problems: list[str], result: dict) -> list[str]:
    """Compile-time 503 for the engine site is the documented closed behavior, not a finding."""
    kinds = set((result.get("legit_error_kinds") or {}).keys())
    if kinds != {"HTTP 503"}:
        return problems
    return [item for item in problems if "legitimate probes failed" not in item]


def run_case(ctx: core.CaseContext, case: core.Case, api: ManagementAPI) -> dict:
    """Measure one attack, check invariants, and return its result row."""
    target = ctx.engines if case.target == "engines" else ctx.app
    window = AttackWindow(target, api)
    canary_before = ctx.stack.canary_count()
    measured = window.run(case.attack)
    canary_after = ctx.stack.canary_count()
    observation = measured.pop("observation", None) or {}
    if not isinstance(observation, dict):
        observation = {"detail": str(observation)}
    state_info = ctx.stack.inspect(target.service)
    hard = _hard_problems(measured, observation, state_info, canary_after - canary_before, target.service)
    soft = _soft_problems(measured, observation)
    if case.allow_compile_503:
        soft = _drop_expected_compile_errors(soft, measured)
    problems = hard + soft
    row = {"id": case.id, "category": case.category, "title": case.title,
           "limit": observation.get("limit", "unknown"), "fail_mode": observation.get("fail_mode", "unknown"),
           "detail": observation.get("detail", ""), "observation": observation.get("observation", {}),
           "canary_leaked": canary_after - canary_before, "hard_failure": bool(hard),
           "container_state": state_info, "verdict": "finding" if problems else "pass", "findings": problems}
    row.update(measured)
    return row


def _write_reports(out_dir: Path, meta: dict, rows: list[dict]) -> None:
    """Write the JSON report and the Markdown results table."""
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"meta": meta, "results": rows,
               "findings": [row["id"] for row in rows if row["verdict"] != "pass"],
               "hard_failures": [row["id"] for row in rows if row.get("hard_failure")]}
    (out_dir / "resource-exhaustion-report.json").write_text(json.dumps(payload, indent=2) + "\n")
    lines = ["# Adversarial resource-exhaustion report", "",
             f"- Mode: {meta['mode']}",
             f"- Image: {meta['image']}",
             f"- Source revision: {meta['revision']}",
             f"- Worst per-row legitimate p50/p95/p99: {meta['legit_p50_ms']}/{meta['legit_p95_ms']}/{meta['legit_p99_ms']} ms",
             f"- Rows: {len(rows)}; findings: {len(payload['findings'])}; hard failures: {len(payload['hard_failures'])}", "",
             "| id | attack | limit that stopped it | failed | peak RSS MB | goroutines | FDs | CPU cores | legit p99 ms | canary leaked | verdict |",
             "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
    for row in rows:
        lines.append(
            f"| {row['id']} | {row['title']} | {row['limit']} | {row['fail_mode']} | {row['peak_rss_mb']} | "
            f"{row['peak_goroutines']} | {row['peak_fds']} | {row['cpu_cores_peak']} | {row['legit_p99_ms']} | "
            f"{row['canary_leaked']} | {row['verdict']} |")
    lines += ["", "## Row detail", ""]
    for row in rows:
        lines.append(f"- **{row['id']}** ({row['verdict']}): {row['detail']}")
        if row["findings"]:
            lines.append("  - FINDING: " + "; ".join(row["findings"]))
    (out_dir / "resource-exhaustion-report.md").write_text("\n".join(lines) + "\n")


def _meta(rows: list[dict], args, revision: str, elapsed: float) -> dict:
    """Summarise the run for the report header."""
    p99 = max((float(row.get("legit_p99_ms", 0.0)) for row in rows), default=0.0)
    return {"mode": "short" if args.short else "long", "image": args.image, "revision": revision,
            "rows": len(rows), "findings": sum(1 for row in rows if row["verdict"] != "pass"),
            "hard_failures": sum(1 for row in rows if row.get("hard_failure")),
            "elapsed_s": round(elapsed, 1), "legit_p99_ms": p99,
            "memory_limits_mb": MEMORY_LIMIT_MB,
            "legit_p95_ms": max((float(row.get("legit_p95_ms", 0.0)) for row in rows), default=0.0),
            "legit_p50_ms": max((float(row.get("legit_p50_ms", 0.0)) for row in rows), default=0.0)}


def _select_cases(ctx: core.CaseContext, only: str) -> list[core.Case]:
    """Return every case, or only the comma-separated IDs named by --only."""
    cases = core.core_cases(ctx) + state.state_cases(ctx)
    wanted = {part.strip() for part in only.split(",") if part.strip()}
    if not wanted:
        return cases
    selected = [case for case in cases if case.id in wanted]
    if not selected:
        raise AssertionError(f"--only matched no case: {sorted(wanted)}")
    return selected


def _run_cases(ctx: core.CaseContext, cases: list[core.Case], api: ManagementAPI,
               progress: Path) -> list[dict]:
    """Run every selected case in order, logging progress and findings as they finish."""
    rows = []
    for case in cases:
        with progress.open("a", encoding="utf-8") as handle:
            handle.write(f"start {case.id}\n")
        row = run_case(ctx, case, api)
        rows.append(row)
        print(f"{row['verdict'].upper()} {row['id']}: {row['detail']} "
              f"[rss {row['peak_rss_mb']} MB, p99 {row['legit_p99_ms']} ms, cpu {row['cpu_cores_peak']} cores]",
              flush=True)
        for problem in row["findings"]:
            print(f"  FINDING: {problem}", flush=True)
        with progress.open("a", encoding="utf-8") as handle:
            handle.write(f"done {case.id} {row['verdict']}\n")
    return rows


def execute(args, parser: FullHelpArgumentParser) -> int:
    """Run the whole harness and return the process exit code."""
    started = time.monotonic()
    out_dir = Path(args.out).resolve()
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {args.image}", flush=True)
        lib.run_command(["docker", "build", "-t", args.image, str(ROOT)], timeout=1800)
    revision = lib.run_command(["git", "-C", str(ROOT), "rev-parse", "HEAD"], timeout=30).strip()
    with lib.open_stack(args.image) as stack:
        stack.dc("--profile", "engines", "up", "--no-build", "--wait", "--wait-timeout", "180", "engines")
        api = ManagementAPI(stack, "app")
        _setup_admin(stack, api)
        sites = _setup_sites(stack, api)
        _configure_policies(api, sites)
        _configure_protection(api, sites["state"])
        app = lib.AppTarget(stack, "app", SITE_HOST)
        engines = lib.AppTarget(stack, "engines", ENGINES_HOST)
        _wait_ready(app, engines, api)
        ctx = core.CaseContext(stack, app, engines, api, sites, args.short)
        cases = _select_cases(ctx, args.only)
        print(f"stack up: project {stack.project}, {len(cases)} cases, mode {'short' if args.short else 'long'}", flush=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        progress = out_dir / "resource-exhaustion-progress.log"
        progress.write_text("", encoding="utf-8")
        rows = _run_cases(ctx, cases, api, progress)
        meta = _meta(rows, args, revision, time.monotonic() - started)
        _write_reports(out_dir, meta, rows)
        findings = [row for row in rows if row["verdict"] != "pass"]
        hard = [row for row in findings if row.get("hard_failure")]
        print(f"report: {out_dir / 'resource-exhaustion-report.md'} ({len(rows)} rows, {len(findings)} findings, "
              f"{len(hard)} hard failures)", flush=True)
        return 1 if hard else 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the harness, and exit nonzero on findings."""
    parser = build_parser()
    if len(sys.argv) == 1 and argv is None:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    if not args.image:
        parser.error("--image must name an Aegis image tag")
    return execute(args, parser)


if __name__ == "__main__":
    sys.exit(main())
