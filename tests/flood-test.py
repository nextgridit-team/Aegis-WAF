#!/usr/bin/env python3
"""Flood test: do real visitors still get through while Aegis is under attack?

Builds Aegis from this checkout, brings up an isolated Compose project with
PostgreSQL, an echo upstream and one replica serving two applications, and
runs floods against the attacked application while normal visitors use both
applications. For every scenario it records the visitors that got through and
how long they waited, the attack responses, peak memory, CPU, goroutines, file
descriptors and open connections, database growth, lost access-log entries,
recovery time and whether the dashboard, management API and MCP stayed usable.
A CRS canary request is sent during every flood to prove inspection still
blocks it.

Modes:
  --short   covering subset of scenarios with 5-6 second floods for the
            nightly run
  default   the full IPv4/IPv6, HTTP/HTTPS, kept-alive/new-connection matrix
            plus the mixed flood, with 10 second floods, for manual runs

Nothing here contacts an external host: only the Compose project's loopback
ports, its own network, documentation hostnames (*.example.com) and
documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
2001:db8::/32) are used. Removes only its own Compose project, containers,
network and volumes on exit.

Exit status: 0 when every scenario met its goals; 1 when a scenario had a hard
failure (replica crash, restart or OOM kill, canary leak, or peak RSS within
5% of the container limit) or missed a capacity goal recorded in the report.
"""

import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import time

import flood_test_cases as cases
import flood_test_lib as lib
import resource_exhaustion_lib as rx
import resource_exhaustion_state as state

from flood_test_cases import ATTACKED_HOST, GOALS, OTHER_HOST, POLICY_LIMITS
from flood_test_lib import FloodManagementAPI, MCPClient, open_flood_stack, create_agent_key

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = "aegis-waf:flood-test"
ADMIN_USER = "flood-admin"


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
        description="Flood-test harness: visitors of two applications during hostile load.",
        epilog=("Examples:\n"
                "  python3 tests/flood-test.py --short --out /tmp/flood-short\n"
                "  python3 tests/flood-test.py --out /tmp/flood\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--short", action="store_true",
                        help="covering subset with 5-6 second floods, for the nightly run")
    parser.add_argument("--image", default=DEFAULT_IMAGE,
                        help="Aegis image tag to build or reuse")
    parser.add_argument("--no-build", action="store_true",
                        help="skip docker build and use the existing --image")
    parser.add_argument("--out", default=".",
                        help="directory for flood-report.json and flood-report.md")
    parser.add_argument("--only", default="",
                        help="comma-separated scenario ids to run (default: all scenarios)")
    return parser


def _setup_admin(api: FloodManagementAPI, stack) -> str:
    """Create the first administrator, sign in and return the password for another session."""
    password = secrets.token_urlsafe(32)
    api.request("POST", "/api/setup", {
        "username": ADMIN_USER, "password": password,
        "secret": (stack.secret_dir / "bootstrap_secret").read_text().strip()}, expected=201)
    api.login(ADMIN_USER, password)
    api.request("GET", "/api/me")
    return password


def _setup_sites(api: FloodManagementAPI, stack) -> dict:
    """Upload one certificate for both demo hosts and create the two applications."""
    cert_dir = stack.temp / "certs"
    cert_dir.mkdir(exist_ok=True)
    cert, key = rx.self_signed_files([ATTACKED_HOST, OTHER_HOST], cert_dir)
    cert_id = api.request("POST", "/api/certificates", {
        "name": "Flood test", "chain_pem": cert.read_text(),
        "private_key_pem": key.read_text()})["id"]
    sites = {}
    for name, host in (("attacked", ATTACKED_HOST), ("other", OTHER_HOST)):
        sites[name] = api.request("POST", "/api/sites", {
            "name": f"Flood {name}", "hostnames": [host], "upstream": "http://upstream:8000",
            "certificate_id": cert_id, "redirect_https": False, "preserve_host": True,
            "enabled": True, "initial_policy_id": 0})["id"]
    return sites


def _network_subnet(stack) -> str:
    """Return the IPv4 subnet of the project's own Docker network."""
    network = json.loads(rx.run_command(
        ["docker", "network", "inspect", f"{stack.project}_default"], timeout=60))[0]
    return network["IPAM"]["Config"][0]["Subnet"]


def _configure_policy(api: FloodManagementAPI, sites: dict) -> None:
    """Enable flood control with fixed budgets on the baseline and assign both applications."""
    policies = api.request("GET", "/api/policies")
    baseline = next(policy for policy in policies
                    if policy["built_in"] and policy["spec"]["mode"] == "block")
    spec = state.policy_write_spec(baseline["spec"])
    spec.update({"flood_enabled": True, "mode": "block",
                 "requests_per_second": POLICY_LIMITS["client_requests_per_second"],
                 "burst": POLICY_LIMITS["client_burst"],
                 "site_requests_per_second": POLICY_LIMITS["site_requests_per_second"],
                 "site_burst": POLICY_LIMITS["site_burst"]})
    assignments = [{"site_id": sites[name], "source_cidrs": [], "priority": 10000}
                   for name in ("attacked", "other")]
    api.request("PUT", f"/api/policies/{baseline['id']}", {
        "spec": spec, "revision": baseline["revision"], "applications": assignments})


def _configure_protection(api: FloodManagementAPI, sites: dict, subnet: str) -> None:
    """Trust the project's network gateway so forwarded client addresses resolve."""
    settings = {
        "mode": "block",
        "requests_per_second": POLICY_LIMITS["client_requests_per_second"],
        "burst": POLICY_LIMITS["client_burst"],
        "site_requests_per_second": POLICY_LIMITS["site_requests_per_second"],
        "site_burst": POLICY_LIMITS["site_burst"],
        "bot_mode": "off", "trusted_proxies": [subnet],
        "client_ip_header": "x-forwarded-for",
    }
    for name in ("attacked", "other"):
        api.request("PUT", f"/api/protection-settings/{sites[name]}", settings)


def _canary_blocked(port: int, host: str) -> bool:
    """Raise unless the site's policy blocks the CRS canary; return True when it does."""
    status, _ = rx.HTTPClient(port, host).get(rx.CANARY_PATH, {"X-Exhaustion-Canary": rx.CANARY_MARKER})
    if status != 403:
        raise AssertionError(f"canary on {host} answered {status}, expected 403")
    return True


def _https_serves(port: int, host: str) -> bool:
    """Raise unless the HTTPS listener completes TLS for host and answers 200."""
    with rx.open_tls(port, host, timeout=5, alpn=["http/1.1"]) as tls:
        tls.sendall(f"GET {lib.VISITOR_PATH} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = tls.recv(200)
    if b" 200 " not in data.split(b"\r\n", 1)[0]:
        raise AssertionError(f"HTTPS listener answered {data[:60]!r} for {host}")
    return True


def _flood_active(port: int, host: str, identity: str) -> bool:
    """Raise unless a burst from one identity past its burst draws a 429; return True when it does."""
    client = rx.HTTPClient(port, host, timeout=10)
    for index in range(80):
        status, _ = client.get(f"{lib.VISITOR_PATH}&warm={index}",
                               {"X-Forwarded-For": identity, "Connection": "keep-alive"})
        if status == 429:
            return True
    raise AssertionError(f"flood control on {host} did not answer 429 for an over-burst client")


def _wait_ready(api: FloodManagementAPI, app, sites: dict) -> None:
    """Wait until both applications serve HTTPS and enforce the configured CRS and flood limits."""
    for host in (ATTACKED_HOST, OTHER_HOST):
        rx.eventually(lambda target=host: _canary_blocked(app.http_port, target), seconds=60)
        rx.eventually(lambda target=host: _https_serves(app.https_port, target), seconds=60)
    for name, host in (("attacked", ATTACKED_HOST), ("other", OTHER_HOST)):
        rx.eventually(lambda target=host, who=name: _flood_active(
            app.http_port, target, cases.WARM_IDENTITIES[who]), seconds=60)


def _select_scenarios(short: bool, only: str) -> list[cases.Scenario]:
    """Return every scenario for the mode, or only the comma-separated IDs named by --only."""
    scenarios = cases.catalogue(short)
    wanted = {part.strip() for part in only.split(",") if part.strip()}
    if not wanted:
        return scenarios
    selected = [scenario for scenario in scenarios if scenario.id in wanted]
    if not selected:
        raise AssertionError(f"--only matched no scenario: {sorted(wanted)}")
    return selected


def _host_info() -> dict:
    """Return the measured machine's CPU count and total memory for the report."""
    memory_kib = 0
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemTotal:"):
            memory_kib = int(line.split()[1])
            break
    return {"cpu_count": os.cpu_count() or 0,
            "memory_gib": round(memory_kib / 1048576, 1)}


def _visitor_cell(summary: dict) -> str:
    """Format one application's visitor success rate and wait percentiles."""
    return f"{summary['ok']}/{summary['requests']} ({summary['ok_ratio'] * 100:.0f}%), p95 {summary['p95_ms']} ms"


def _control_cell(control: dict) -> str:
    """Format dashboard, API and MCP p95 waits and failure count."""
    return (f"dash {control['dashboard']['p95_ms']} / api {control['api']['p95_ms']} / "
            f"mcp {control['mcp']['p95_ms']} ms, {control['failures_total']} failed")


def _write_reports(out_dir: Path, meta: dict, rows: list[dict]) -> None:
    """Write the JSON report and the Markdown results table."""
    out_dir.mkdir(parents=True, exist_ok=True)
    hard = [row["id"] for row in rows if row.get("hard_failure")]
    goal = [row["id"] for row in rows if row.get("goal_failed")]
    findings = [row["id"] for row in rows if row["verdict"] != "pass"]
    payload = {"meta": meta, "results": rows, "goals": dict(GOALS),
               "findings": findings, "hard_failures": hard, "goal_failures": goal}
    (out_dir / "flood-report.json").write_text(json.dumps(payload, indent=2) + "\n")
    lines = ["# Flood test report", "",
             f"- Mode: {meta['mode']}",
             f"- Image: {meta['image']}",
             f"- Source revision: {meta['revision']}",
             f"- Machine: {meta['host']['cpu_count']} CPUs, {meta['host']['memory_gib']} GiB memory",
             f"- Flood policy: {meta['policy_limits']['client_requests_per_second']} requests/s per client "
             f"(burst {meta['policy_limits']['client_burst']}), "
             f"{meta['policy_limits']['site_requests_per_second']} requests/s per application "
             f"(burst {meta['policy_limits']['site_burst']})",
             f"- Scenarios: {len(rows)}; findings: {len(findings)}; hard failures: {len(hard)}; "
             f"goal failures: {len(goal)}",
             f"- Elapsed: {meta['elapsed_s']} s", "",
             "## Capacity goals", "",
             "| Goal | Value |", "| --- | --- |"]
    for name, value in sorted(GOALS.items()):
        lines.append(f"| {name} | {value} |")
    lines += ["", "## Results", "",
              "| scenario | attacked application visitors | other application visitors | target rps | "
              "peak RSS MB | CPU cores (avg/peak) | open connections | DB growth MB | lost logs | "
              "recovery s | dashboard / API / MCP | verdict |",
              "| --- | --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- | --- |"]
    for row in rows:
        resources = row["resources"]
        lines.append(
            f"| {row['id']} | {_visitor_cell(row['visitors']['attacked'])} | "
            f"{_visitor_cell(row['visitors']['other'])} | {row['target_rps']:.0f} | "
            f"{resources['peak_rss_mb']} | {resources['cpu_cores_average']}/"
            f"{resources['cpu_cores_peak']} | {resources['peak_open_connections']} | "
            f"{row['database']['growth_bytes'] / 1048576:.1f} | {row['logs']['lost']} | "
            f"{row['recovery']['recovery_s']} | {_control_cell(row['control_plane'])} | "
            f"{row['verdict']} |")
    lines += ["", "## Scenario detail", ""]
    for row in rows:
        attacker = row["attacker"]
        lines.append(
            f"- **{row['id']}** ({row['verdict']}): `{row['title']}`; attack sent "
            f"{attacker['attempts']} requests at {attacker['achieved_rps']} requests/s, answers "
            f"{attacker['statuses']}, transport errors {attacker['error_total']}; slow connections "
            f"{row['slow_connections']}; canary {row['canary']['statuses']}; recovery "
            f"{row['recovery']['recovery_s']} s ({row['recovery']['statuses']}).")
        if row["findings"]:
            for finding in row["findings"]:
                lines.append(f"  - FINDING: {finding}")
    (out_dir / "flood-report.md").write_text("\n".join(lines) + "\n")


def _meta(rows: list[dict], args, revision: str, elapsed: float) -> dict:
    """Summarise the run for the report header."""
    return {"mode": "short" if args.short else "long", "image": args.image, "revision": revision,
            "host": _host_info(), "policy_limits": dict(POLICY_LIMITS),
            "rows": len(rows), "findings": sum(1 for row in rows if row["verdict"] != "pass"),
            "hard_failures": sum(1 for row in rows if row.get("hard_failure")),
            "goal_failures": sum(1 for row in rows if row.get("goal_failed")),
            "elapsed_s": round(elapsed, 1),
            "app_memory_limit_mb": cases.APP_MEMORY_LIMIT_MB}


def _run_cases(ctx: cases.HarnessContext, scenarios: list[cases.Scenario],
               progress: Path) -> list[dict]:
    """Run every scenario in order, logging progress and findings as they finish."""
    rows = []
    for scenario in scenarios:
        with progress.open("a", encoding="utf-8") as handle:
            handle.write(f"start {scenario.id}\n")
        row = cases.run_scenario(ctx, scenario)
        rows.append(row)
        attacked, other = row["visitors"]["attacked"], row["visitors"]["other"]
        print(f"{row['verdict'].upper()} {row['id']}: attacked visitors {attacked['ok']}/"
              f"{attacked['requests']} ok (p95 {attacked['p95_ms']} ms), other {other['ok']}/"
              f"{other['requests']} ok (p95 {other['p95_ms']} ms), rss "
              f"{row['resources']['peak_rss_mb']} MB, recovery {row['recovery']['recovery_s']} s",
              flush=True)
        for finding in row["findings"]:
            print(f"  FINDING: {finding}", flush=True)
        with progress.open("a", encoding="utf-8") as handle:
            handle.write(f"done {scenario.id} {row['verdict']}\n")
    return rows


def execute(args, parser: FullHelpArgumentParser) -> int:
    """Run the whole harness and return the process exit code."""
    started = time.monotonic()
    out_dir = Path(args.out).resolve()
    if not args.no_build:
        print(f"building Aegis image from {ROOT} as {args.image}", flush=True)
        rx.run_command(["docker", "build", "-t", args.image, str(ROOT)], timeout=1800)
    revision = rx.run_command(["git", "-C", str(ROOT), "rev-parse", "HEAD"], timeout=30).strip()
    with open_flood_stack(args.image) as stack:
        api = FloodManagementAPI(stack, "app")
        password = _setup_admin(api, stack)
        sites = _setup_sites(api, stack)
        subnet = _network_subnet(stack)
        _configure_policy(api, sites)
        _configure_protection(api, sites, subnet)
        app = rx.AppTarget(stack, "app", ATTACKED_HOST)
        other_app = rx.AppTarget(stack, "app", OTHER_HOST)
        _wait_ready(api, app, sites)
        control_api = FloodManagementAPI(stack, "app")
        control_api.login(ADMIN_USER, password)
        password = ""
        key = create_agent_key(stack, api, ["read"])
        mcp = MCPClient(f"{api.base}/mcp", key["api_key"], api.context)
        key["api_key"] = ""
        del key
        rx.eventually(lambda: mcp.call_tool("get_agent_identity", {}), seconds=30)
        ctx = cases.HarnessContext(stack, api, control_api, mcp, app, other_app, args.short)
        scenarios = _select_scenarios(args.short, args.only)
        print(f"stack up: project {stack.project}, {len(scenarios)} scenarios, mode "
              f"{'short' if args.short else 'long'}", flush=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        progress = out_dir / "flood-test-progress.log"
        progress.write_text("", encoding="utf-8")
        rows = _run_cases(ctx, scenarios, progress)
        mcp.clear()
        meta = _meta(rows, args, revision, time.monotonic() - started)
        _write_reports(out_dir, meta, rows)
        hard = [row for row in rows if row.get("hard_failure")]
        goal = [row for row in rows if row.get("goal_failed")]
        print(f"report: {out_dir / 'flood-report.md'} ({len(rows)} scenarios, "
              f"{meta['findings']} findings, {len(hard)} hard failures, {len(goal)} goal failures)",
              flush=True)
        return 1 if hard or goal else 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the harness, and exit nonzero on failures."""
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
