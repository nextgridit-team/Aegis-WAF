#!/usr/bin/env python3
"""Check a chart-verifier JSON report for the Aegis WAF Helm chart.

The community profile is the one the OpenShift chart collection uses for
community charts. Its helm-lint check is mandatory; the chart-verifier also
reports checks that cannot pass for a chart published from this repository
outside Red Hat: images-are-certified (the project images are not in the Red
Hat registry), chart-testing (needs a real OpenShift cluster) and
signature-is-valid (the chart is signed with cosign, not a PGP key). This
checker requires every other community check to pass, so a broken README,
schema, values file, test hook or annotation fails the workflow.
"""
import argparse
import json
import sys
from pathlib import Path
from typing import NoReturn

EXPECTED_CHECKS = (
    "v1.0/helm-lint",
    "v1.0/contains-values",
    "v1.0/contains-values-schema",
    "v1.0/has-readme",
    "v1.0/is-helm-v3",
    "v1.0/required-annotations-present",
    "v1.1/has-kubeversion",
    "v1.0/not-contains-crds",
    "v1.0/not-contain-csi-objects",
    "v1.0/contains-test",
    "v1.0/has-notes",
)
ALLOWED_NON_PASSING = {
    "v1.0/signature-is-valid": {"SKIPPED", "FAIL"},
    "v1.1/images-are-certified": {"FAIL", "PASS"},
    "v1.0/chart-testing": {"FAIL", "PASS"},
}


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the message and full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def check_report(report: object) -> list[str]:
    """Return every problem found in a parsed report; an empty list passes."""
    if not isinstance(report, dict):
        return ["report is not a JSON object"]
    problems: list[str] = []
    metadata = report.get("metadata")
    tool = metadata.get("tool") if isinstance(metadata, dict) else None
    profile = tool.get("profile") if isinstance(tool, dict) else None
    if not isinstance(profile, dict):
        return ["report has no tool profile"]
    if str(profile.get("vendorType", "")).lower() != "community":
        problems.append(f"profile vendorType is {profile.get('vendorType')!r}, expected community")
    results = report.get("results")
    if not isinstance(results, list) or not results:
        return problems + ["report has no results"]
    outcomes: dict[str, tuple[str, str]] = {}
    for result in results:
        if not isinstance(result, dict):
            problems.append("a result entry is not an object")
            continue
        name = str(result.get("check", ""))
        outcomes[name] = (str(result.get("outcome", "")), str(result.get("type", "")))
    for name in EXPECTED_CHECKS:
        if name not in outcomes:
            problems.append(f"expected check {name} is missing from the report")
            continue
        outcome, kind = outcomes[name]
        if outcome != "PASS":
            problems.append(f"{name} is {outcome} ({kind}), expected PASS")
    for name, (outcome, _) in outcomes.items():
        if name in ALLOWED_NON_PASSING:
            allowed = ALLOWED_NON_PASSING[name]
            if outcome not in allowed:
                problems.append(f"{name} is {outcome}, expected one of {sorted(allowed)}")
        elif outcome != "PASS":
            problems.append(f"unexpected check {name} is {outcome}")
    return problems


def main(argv: list[str] | None = None) -> int:
    """Read one chart-verifier JSON report and print whether it passes."""
    parser = FullHelpArgumentParser(description=__doc__)
    parser.add_argument("report", help="path to the chart-verifier JSON report")
    args = parser.parse_args(argv)
    path = Path(args.report)
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"{args.report}: cannot read the report: {error}", file=sys.stderr)
        return 1
    problems = check_report(report)
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print("PASS: chart-verifier community report has every expected check passing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
