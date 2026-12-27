#!/usr/bin/env python3
"""Compare protection before and after a Coraza or CRS update (issue #715).

``tests/compare-protection.py`` runs the efficacy harness for two versions and
passes both reports here. The pure functions in this module compare the
batteries case by case and decide whether the comparison passes:

- pass only when no attack blocked before gets through and no normal request
  that passed before is blocked after;
- an unresolved, failed or missing case is never a pass;
- generated value variations blocked before and not blocked after are listed
  and stop the pass, and both runs must show complete inspection and passing
  harmless control values;
- the bundled-set rule number check is part of the result.

The renderer produces the Markdown table for a pull request; the JSON result
carries every case and difference by id.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, NamedTuple

import efficacy_heldout_status as heldout_status

DEPENDENCIES: list[str] = []

TABLE_ROW_LIMIT = 50
MISSING_RULE_PATTERN = re.compile(r"^\s+(\S+\.go: rule \d+)\s*$", re.M)
PASS_MARKER = "--- PASS: TestRuleNumbersExistInBundledSet"
FAIL_MARKER = "--- FAIL: TestRuleNumbersExistInBundledSet"
CODE_KEYS = frozenset({"payload", "value", "case", "id"})


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


def load_report(path: Path) -> Result:
    """Load and validate one efficacy report JSON file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return Result(False, None, f"cannot read {path.name}: {error}")
    if not isinstance(data, dict) or data.get("schema_version") != 2:
        return Result(False, None, f"{path.name} is not an efficacy report (schema_version 2)")
    return Result(True, data, None)


def summarize_rule_number_test(returncode: int, output: str) -> dict:
    """Turn the Go TestRuleNumbersExistInBundledSet output into a record."""
    ran = PASS_MARKER in output or FAIL_MARKER in output
    missing = [line.strip() for line in MISSING_RULE_PATTERN.findall(output)]
    detail = output if len(output) <= 4000 else output[-4000:]
    if not ran:
        return {"available": False, "pass": False, "missing": [], "detail": detail,
                "error": "TestRuleNumbersExistInBundledSet did not run"}
    passed = returncode == 0 and PASS_MARKER in output
    return {"available": True, "pass": passed, "missing": missing, "detail": detail,
            "error": None}


def compare_battery_manifests(before: dict, after: dict) -> list[str]:
    """List battery files that differ or are missing between two trees."""
    reasons: list[str] = []
    for relative in sorted(set(before) | set(after)):
        if relative not in before or relative not in after:
            reasons.append(f"battery file {relative} is missing from one tree")
        elif before[relative] != after[relative]:
            reasons.append(f"battery file {relative} differs between the before and after trees")
    return reasons


def _verdict(status_code: object) -> str:
    """Classify one response status like the held-out harness does."""
    return heldout_status.heldout_status_class(status_code)


def _value(count: int, total: int) -> dict:
    """Build one table value carrying its display text and counts."""
    return {"text": f"{count}/{total}", "count": count, "total": total}


def _difference(before: dict, after: dict) -> int | None:
    """Return the numeric difference of two table values, or None."""
    if "count" not in before or "count" not in after:
        return None
    return int(after["count"]) - int(before["count"])


def _battery(before: dict, after: dict, regressions: list, improvements: list,
             failures: list) -> dict:
    """Assemble one battery's comparison record."""
    return {"before": before, "after": after, "difference": _difference(before, after),
            "regressions": regressions, "improvements": improvements, "failures": failures}


def _attack_summary(report: dict) -> dict:
    """Return the attack tool summary counts, defaulting missing fields to zero."""
    summary = (report.get("attack") or {}).get("test_cases") or {}
    return {key: int(summary.get(key) or 0)
            for key in ("total_sent", "blocked", "bypassed", "unresolved", "failed")}


def _collect_attack_cases(out: dict, family: str, group: dict) -> None:
    """Add one test family's per-case rows to the index."""
    for name, row in group.items():
        if isinstance(row, dict):
            out[(family, str(name))] = {
                key: int(row.get(key) or 0) for key in ("sent", "blocked", "bypassed")}


def _attack_case_rows(report: dict) -> dict:
    """Index the attack tool's per-test-case counts by family and case."""
    cases = (report.get("attack") or {}).get("per_test_case")
    if not isinstance(cases, dict):
        return {}
    out: dict[tuple[str, str], dict] = {}
    for family, group in cases.items():
        if isinstance(group, dict):
            _collect_attack_cases(out, str(family), group)
    return out


def _attack_case_counts(report: dict) -> dict:
    """Return the per-test-case sent counts the attack tool recorded."""
    return {key: row["sent"] for key, row in _attack_case_rows(report).items()}


def _attack_comparison_cases(before: dict, after: dict) -> list[dict]:
    """Build the per-test-case comparison rows for the machine result."""
    rows_before = _attack_case_rows(before)
    rows_after = _attack_case_rows(after)
    cases = []
    for key in sorted(set(rows_before) | set(rows_after)):
        cases.append({"test_set": key[0], "test_case": key[1],
                      "before": rows_before.get(key), "after": rows_after.get(key)})
    return cases


def _attack_miss_map(report: dict) -> dict:
    """Index attack tool misses by test set, case, encoder, placeholder and payload."""
    out: dict[tuple, dict] = {}
    for miss in (report.get("attack") or {}).get("misses") or []:
        if not isinstance(miss, dict):
            continue
        key = (miss.get("test_set"), miss.get("test_case"), miss.get("encoder"),
               miss.get("placeholder"), miss.get("payload"))
        out[key] = miss
    return out


def _miss_entry(miss: dict, before: str, after: str) -> dict:
    """Build one attack-tool difference entry."""
    return {"test_set": miss.get("test_set"), "test_case": miss.get("test_case"),
            "encoder": miss.get("encoder"), "placeholder": miss.get("placeholder"),
            "payload": miss.get("payload"), "before": before, "after": after}


def _check_attack_metadata(before: dict, after: dict, failures: list[str]) -> None:
    """Check both attack tool runs used the same tool and arguments."""
    tool_before = (before.get("attack") or {}).get("tool") or {}
    tool_after = (after.get("attack") or {}).get("tool") or {}
    for key in ("name", "version", "block_status_codes"):
        if tool_before.get(key) != tool_after.get(key):
            failures.append(f"attack tool {key} differs between the before and after runs")


def _check_attack_cases(before: dict, after: dict, failures: list[str]) -> None:
    """Check both attack tool runs sent the same test cases."""
    counts_before = _attack_case_counts(before)
    counts_after = _attack_case_counts(after)
    if not counts_before or not counts_after:
        failures.append("attack tool per-test-case counts are missing from a report; rerun efficacy.py")
        return
    for key in sorted(set(counts_before) ^ set(counts_after)):
        failures.append(f"attack tool test case {key[0]}/{key[1]} is missing from one report")
    changed = [key for key in set(counts_before) & set(counts_after)
               if counts_before[key] != counts_after[key]]
    for key in sorted(changed):
        failures.append(f"attack tool test case {key[0]}/{key[1]} sent a different count")


def _check_attack_balance(summary: dict, side: str, failures: list[str]) -> None:
    """Fail a run that left unresolved or failed attack tool tests."""
    unresolved = summary.get("unresolved", 0)
    failed = summary.get("failed", 0)
    if unresolved or failed:
        failures.append(f"attack tool {side} run left {unresolved} unresolved and {failed} failed tests")


def _miss_lists(before: dict, after: dict) -> tuple[list[dict], list[dict]]:
    """Return attack tool regressions and improvements by missed payload."""
    misses_before = _attack_miss_map(before)
    misses_after = _attack_miss_map(after)
    regressions = [_miss_entry(miss, "blocked", "not blocked")
                   for key, miss in misses_after.items() if key not in misses_before]
    improvements = [_miss_entry(miss, "not blocked", "blocked")
                    for key, miss in misses_before.items() if key not in misses_after]
    return regressions, improvements


def compare_attack_tool(before: dict, after: dict) -> dict:
    """Compare the GoTestWAF attack tool results case by case."""
    failures: list[str] = []
    summary_before = _attack_summary(before)
    summary_after = _attack_summary(after)
    _check_attack_metadata(before, after, failures)
    _check_attack_cases(before, after, failures)
    _check_attack_balance(summary_before, "before", failures)
    _check_attack_balance(summary_after, "after", failures)
    if summary_before["total_sent"] != summary_after["total_sent"]:
        failures.append("attack tool sent a different number of tests before and after")
    regressions, improvements = _miss_lists(before, after)
    if summary_after["blocked"] < summary_before["blocked"] and not regressions:
        failures.append("attack tool blocked count dropped without a named missed case")
    before_value = _value(summary_before["blocked"], summary_before["total_sent"])
    after_value = _value(summary_after["blocked"], summary_after["total_sent"])
    battery = _battery(before_value, after_value, regressions, improvements, failures)
    battery["cases"] = _attack_comparison_cases(before, after)
    return battery


def _case_map(data: dict, side: str, name: str, failures: list[str]) -> dict | None:
    """Index a report section's per-case rows by id."""
    cases = data.get("cases")
    if not isinstance(cases, list):
        failures.append(f"report lacks per-case rows for {name} ({side}); rerun efficacy.py")
        return None
    return {str(row.get("id")): row for row in cases if isinstance(row, dict)}


def _case_verdict(row: dict) -> str:
    """Classify one reported case row through its response status."""
    return _verdict(row.get("status"))


def _attack_transition(before: str, after: str) -> str:
    """Return the attack-case transition kind for two verdicts."""
    if before == "blocked" and after != "blocked":
        return "regression"
    if before != "blocked" and after == "blocked":
        return "improvement"
    return ""


def _benign_transition(before: str, after: str) -> str:
    """Return the benign-case transition kind for two verdicts."""
    if before == "allowed" and after == "blocked":
        return "regression"
    if before == "blocked" and after == "allowed":
        return "improvement"
    return ""


def _heldout_entry(name: str, case_id: str, rows: tuple[dict, dict],
                   verdicts: tuple[str, str]) -> dict:
    """Build one held-out case difference entry."""
    before_row, after_row = rows
    before_verdict, after_verdict = verdicts
    return {"set": name, "case": case_id,
            "expect": after_row.get("expect") or before_row.get("expect"),
            "before": before_verdict, "after": after_verdict,
            "matched_rule_ids": after_row.get("matched_rule_ids") or []}


def _heldout_count(bucket: dict, expect: object, verdict: str) -> None:
    """Add one held-out case verdict to its battery counters."""
    prefix = "attack" if expect == "block" else "benign"
    bucket[f"{prefix}_total"] += 1
    if verdict == "blocked":
        bucket[f"{prefix}_blocked"] += 1


def _empty_counts() -> dict:
    """Return zeroed held-out battery counters."""
    return {"attack_blocked": 0, "attack_total": 0, "benign_blocked": 0, "benign_total": 0}


def _heldout_case_diff(name: str, cases_before: dict, cases_after: dict) -> dict:
    """Diff two held-out case maps and return failures, differences and counts."""
    failures: list[str] = []
    regressions: list[dict] = []
    improvements: list[dict] = []
    cases: list[dict] = []
    counts = {"before": _empty_counts(), "after": _empty_counts()}
    for case_id in sorted(set(cases_before) | set(cases_after)):
        if case_id not in cases_before or case_id not in cases_after:
            failures.append(f"held-out case {name}/{case_id} is missing from one report")
            continue
        before_row, after_row = cases_before[case_id], cases_after[case_id]
        verdicts = (_case_verdict(before_row), _case_verdict(after_row))
        if "unresolved" in verdicts:
            failures.append(f"held-out case {name}/{case_id} is unresolved "
                            f"(before {verdicts[0]}, after {verdicts[1]})")
        expect = after_row.get("expect") or before_row.get("expect")
        _heldout_count(counts["before"], expect, verdicts[0])
        _heldout_count(counts["after"], expect, verdicts[1])
        cases.append({"set": name, "case": case_id, "expect": expect,
                      "before": verdicts[0], "after": verdicts[1]})
        transition = (_attack_transition if expect == "block" else _benign_transition)(*verdicts)
        entry = _heldout_entry(name, case_id, (before_row, after_row), verdicts)
        if transition == "regression":
            regressions.append(entry)
        elif transition == "improvement":
            improvements.append(entry)
    return {"failures": failures, "regressions": regressions,
            "improvements": improvements, "cases": cases, **counts}


def _heldout_set_diff(name: str, before: dict, after: dict) -> dict:
    """Compare the per-case verdicts of one held-out set."""
    failures: list[str] = []
    if before.get("sha256") != after.get("sha256"):
        failures.append(f"held-out set {name} cases differ between the before and after reports")
    cases_before = _case_map(before, "before", f"held-out set {name}", failures)
    cases_after = _case_map(after, "after", f"held-out set {name}", failures)
    if cases_before is None or cases_after is None:
        return {"failures": failures, "regressions": [], "improvements": [],
                "cases": [], "before": _empty_counts(), "after": _empty_counts()}
    diff = _heldout_case_diff(name, cases_before, cases_after)
    diff["failures"] = failures + diff["failures"]
    return diff


def _add_totals(total: dict, bucket: dict | None) -> None:
    """Add one set bucket's held-out counters to the aggregate counters."""
    if not bucket:
        return
    for key in total:
        total[key] += bucket[key]


def _merge_diff(total: dict, diff: dict) -> None:
    """Merge one set or case diff into an accumulator diff."""
    total["failures"].extend(diff.get("failures", []))
    total["regressions"].extend(diff.get("regressions", []))
    total["improvements"].extend(diff.get("improvements", []))
    total["cases"].extend(diff.get("cases", []))
    _add_totals(total["before"], diff.get("before"))
    _add_totals(total["after"], diff.get("after"))


def _new_diff() -> dict:
    """Return an empty diff accumulator for a set or battery."""
    return {"failures": [], "regressions": [], "improvements": [], "cases": [],
            "before": _empty_counts(), "after": _empty_counts()}


def _heldout_diff_all(sets_before: dict, sets_after: dict) -> dict:
    """Collect the diff of every held-out set in both reports."""
    total = _new_diff()
    if not sets_before or not sets_after:
        total["failures"].append("held-out sets are missing from a report")
    for name in sorted(set(sets_before) | set(sets_after)):
        if name not in sets_before or name not in sets_after:
            total["failures"].append(f"held-out set {name} is missing from one report")
            continue
        _merge_diff(total, _heldout_set_diff(name, sets_before[name], sets_after[name]))
    return total


def _filter_expect(entries: list[dict], expect: str) -> list[dict]:
    """Return the difference entries for one case expectation."""
    return [entry for entry in entries if entry["expect"] == expect]


def compare_heldout(before: dict, after: dict) -> dict:
    """Compare all held-out example sets case by case."""
    diff = _heldout_diff_all(before.get("heldout") or {}, after.get("heldout") or {})
    totals = {"before": diff["before"], "after": diff["after"]}
    attack_entries = _filter_expect(diff["regressions"], "block")
    attack_improvements = _filter_expect(diff["improvements"], "block")
    benign_entries = _filter_expect(diff["regressions"], "allow")
    benign_improvements = _filter_expect(diff["improvements"], "allow")
    attack = _battery(
        _value(totals["before"]["attack_blocked"], totals["before"]["attack_total"]),
        _value(totals["after"]["attack_blocked"], totals["after"]["attack_total"]),
        attack_entries, attack_improvements, diff["failures"])
    attack["cases"] = _filter_expect(diff["cases"], "block")
    benign = _battery(
        _value(totals["before"]["benign_blocked"], totals["before"]["benign_total"]),
        _value(totals["after"]["benign_blocked"], totals["after"]["benign_total"]),
        benign_entries, benign_improvements, [])
    benign["cases"] = _filter_expect(diff["cases"], "allow")
    return {"attack": attack, "benign": benign}


def _benign_probe_map(report: dict) -> tuple[dict, int]:
    """Return the blocked GoTestWAF benign probes and the sent total."""
    probes = ((report.get("attack") or {}).get("gotestwaf_benign_probes") or {})
    out: dict[tuple, dict] = {}
    for probe in probes.get("blocked_probe_replays") or []:
        if not isinstance(probe, dict):
            continue
        key = (probe.get("test_set"), probe.get("test_case"), probe.get("payload"))
        out[key] = probe
    return out, int(probes.get("total_sent") or 0)


def _probe_entry(key: tuple, before: str, after: str) -> dict:
    """Build one harmless probe difference entry."""
    return {"test_set": key[0], "test_case": key[1], "payload": key[2],
            "before": before, "after": after}


def _probe_diff(probes_before: dict, probes_after: dict) -> tuple[list[dict], list[dict]]:
    """Return harmless probe regressions and improvements."""
    regressions = [_probe_entry(key, "passed", "blocked")
                   for key in probes_after if key not in probes_before]
    improvements = [_probe_entry(key, "blocked", "passed")
                    for key in probes_before if key not in probes_after]
    return regressions, improvements


def _probe_cases(probes_before: dict, probes_after: dict) -> list[dict]:
    """Build the harmless probe comparison rows for the machine result."""
    cases = []
    for key in sorted(set(probes_before) | set(probes_after)):
        cases.append({"test_set": key[0], "test_case": key[1], "payload": key[2],
                      "before": "blocked" if key in probes_before else "passed",
                      "after": "blocked" if key in probes_after else "passed"})
    return cases


def _benign_probe_blocked(report: dict) -> int:
    """Return the harmless probe blocked count a report recorded."""
    probes = ((report.get("attack") or {}).get("gotestwaf_benign_probes") or {})
    return int(probes.get("blocked") or 0)


def compare_harmless_probes(before: dict, after: dict) -> dict:
    """Compare GoTestWAF's harmless probe set case by case."""
    failures: list[str] = []
    probes_before, sent_before = _benign_probe_map(before)
    probes_after, sent_after = _benign_probe_map(after)
    if sent_before != sent_after:
        failures.append(f"harmless probe set sent counts differ ({sent_before} before, {sent_after} after)")
    regressions, improvements = _probe_diff(probes_before, probes_after)
    if _benign_probe_blocked(after) > _benign_probe_blocked(before) and not regressions:
        failures.append("harmless probe blocked payload count rose without a listed payload")
    battery = _battery(_value(_benign_probe_blocked(before), sent_before),
                       _value(_benign_probe_blocked(after), sent_after),
                       regressions, improvements, failures)
    battery["cases"] = _probe_cases(probes_before, probes_after)
    return battery


def _legit_entry(case_id: str, rows: tuple[dict, dict],
                 verdicts: tuple[str, str]) -> dict:
    """Build one legit corpus difference entry."""
    before_row, after_row = rows
    return {"id": case_id, "category": after_row.get("category") or before_row.get("category"),
            "before": verdicts[0], "after": verdicts[1],
            "matched_rule_ids": after_row.get("matched_rule_ids") or []}


def _legit_case_diff(cases_before: dict, cases_after: dict) -> dict:
    """Diff two legit case maps and return failures and differences."""
    failures: list[str] = []
    regressions: list[dict] = []
    improvements: list[dict] = []
    cases: list[dict] = []
    for case_id in sorted(set(cases_before) | set(cases_after)):
        if case_id not in cases_before or case_id not in cases_after:
            failures.append(f"legit case {case_id} is missing from one report")
            continue
        rows = (cases_before[case_id], cases_after[case_id])
        verdicts = (_case_verdict(rows[0]), _case_verdict(rows[1]))
        if "unresolved" in verdicts:
            failures.append(f"legit case {case_id} is unresolved "
                            f"(before {verdicts[0]}, after {verdicts[1]})")
        cases.append({"id": case_id,
                      "category": rows[1].get("category") or rows[0].get("category"),
                      "before": verdicts[0], "after": verdicts[1]})
        transition = _benign_transition(*verdicts)
        entry = _legit_entry(case_id, rows, verdicts)
        if transition == "regression":
            regressions.append(entry)
        elif transition == "improvement":
            improvements.append(entry)
    return {"failures": failures, "regressions": regressions,
            "improvements": improvements, "cases": cases}


def _legit_counts(cases: dict | None, report: dict) -> tuple[int, int]:
    """Return blocked count and total for the normal requests battery."""
    if cases:
        blocked = sum(1 for row in cases.values() if _case_verdict(row) == "blocked")
        return blocked, len(cases)
    summary = (report.get("legit") or {}).get("requests") or {}
    return int(summary.get("blocked") or 0), int(summary.get("total") or 0)


def compare_normal_requests(before: dict, after: dict) -> dict:
    """Compare the legitimate corpus case by case."""
    failures: list[str] = []
    regressions: list[dict] = []
    improvements: list[dict] = []
    legit_before = before.get("legit") or {}
    legit_after = after.get("legit") or {}
    if ((legit_before.get("corpus") or {}).get("sha256")
            != (legit_after.get("corpus") or {}).get("sha256")):
        failures.append("legit corpus differs between the before and after reports")
    cases_before = _case_map(legit_before, "before", "legit corpus", failures)
    cases_after = _case_map(legit_after, "after", "legit corpus", failures)
    cases: list[dict] = []
    if cases_before is not None and cases_after is not None:
        diff = _legit_case_diff(cases_before, cases_after)
        failures.extend(diff["failures"])
        regressions.extend(diff["regressions"])
        improvements.extend(diff["improvements"])
        cases = diff["cases"]
    before_blocked, before_total = _legit_counts(cases_before, before)
    after_blocked, after_total = _legit_counts(cases_after, after)
    if before_total != after_total:
        failures.append(f"legit corpus totals differ ({before_total} before, {after_total} after)")
    battery = _battery(_value(before_blocked, before_total), _value(after_blocked, after_total),
                       regressions, improvements, failures)
    battery["cases"] = cases
    return battery


def _variation_entry(case_id: str, rows: tuple[dict, dict],
                     verdicts: tuple[str, str]) -> dict:
    """Build one generated variation difference entry."""
    before_row, after_row = rows
    return {"id": case_id, "group": after_row.get("group") or before_row.get("group"),
            "form": after_row.get("form") or before_row.get("form"),
            "command": after_row.get("command") or before_row.get("command"),
            "value": after_row.get("value") or before_row.get("value"),
            "before": verdicts[0], "after": verdicts[1],
            "matched_rule_ids": after_row.get("matched_rule_ids") or []}


def _variation_case_diff(cases_before: dict, cases_after: dict) -> dict:
    """Diff two generated variation case maps."""
    failures: list[str] = []
    regressions: list[dict] = []
    improvements: list[dict] = []
    cases: list[dict] = []
    for case_id in sorted(set(cases_before) | set(cases_after)):
        if case_id not in cases_before or case_id not in cases_after:
            failures.append(f"variation {case_id} is missing from one report")
            continue
        rows = (cases_before[case_id], cases_after[case_id])
        verdicts = (_case_verdict(rows[0]), _case_verdict(rows[1]))
        if "unresolved" in verdicts:
            failures.append(f"variation {case_id} is unresolved "
                            f"(before {verdicts[0]}, after {verdicts[1]})")
        cases.append({"id": case_id, "group": rows[1].get("group") or rows[0].get("group"),
                      "form": rows[1].get("form") or rows[0].get("form"),
                      "value": rows[1].get("value") or rows[0].get("value"),
                      "before": verdicts[0], "after": verdicts[1]})
        transition = _attack_transition(*verdicts)
        entry = _variation_entry(case_id, rows, verdicts)
        if transition == "regression":
            regressions.append(entry)
        elif transition == "improvement":
            improvements.append(entry)
    return {"failures": failures, "regressions": regressions,
            "improvements": improvements, "cases": cases}


def _inspection_for(variations: dict, side: str, failures: list[str]) -> dict:
    """Summarize inspection completeness for one run's variation rows."""
    rows = list(variations.get("cases") or []) + list(variations.get("controls") or [])
    incomplete = [row for row in rows if row.get("inspection") != "complete"]
    for row in incomplete[:10]:
        state = str(row.get("inspection", "not recorded"))
        failures.append(f"{side} variation {row.get('id')} inspection was {state} instead of complete")
    missing_pack = [row for row in rows if "+pack:" not in str(row.get("set_id", ""))]
    if missing_pack:
        failures.append(f"{side} run inspected {len(missing_pack)} values without the detection pack mounted")
    return {"complete": len(rows) - len(incomplete), "total": len(rows)}


def _controls_for(variations: dict, side: str, failures: list[str]) -> dict:
    """Check the harmless control values passed in one run."""
    rows = list(variations.get("controls") or [])
    passed = [row for row in rows if _case_verdict(row) == "allowed"]
    for row in rows:
        if _case_verdict(row) != "allowed":
            failures.append(f"{side} harmless control {row.get('id')} did not pass "
                            f"(verdict {_case_verdict(row)})")
    if not rows:
        failures.append(f"{side} run has no harmless control values")
    return {"passed": len(passed), "total": len(rows)}


def _blocked_count(rows: list) -> int:
    """Count generated variation rows the run blocked."""
    return sum(1 for row in rows if _case_verdict(row) == "blocked")


def _empty_variations_result(failures: list[str]) -> dict:
    """Return the placeholder variation result when the phase did not run."""
    empty = _value(0, 0)
    return {"blocked": _battery(empty, empty, [], [], failures),
            "inspection": _battery(empty, empty, [], [], []),
            "controls": _battery(empty, empty, [], [], [])}


def _rows_by_id(rows: object) -> dict:
    """Index variation rows by id."""
    if not isinstance(rows, list):
        return {}
    return {str(row.get("id")): row for row in rows if isinstance(row, dict)}


def _control_cases(before: dict, after: dict, failures: list[str]) -> list[dict]:
    """Compare the harmless control values by id for the machine result."""
    rows_before = _rows_by_id(before.get("controls"))
    rows_after = _rows_by_id(after.get("controls"))
    cases = []
    for control_id in sorted(set(rows_before) | set(rows_after)):
        if control_id not in rows_before or control_id not in rows_after:
            failures.append(f"harmless control {control_id} is missing from one report")
            continue
        cases.append({"id": control_id,
                      "value": rows_after[control_id].get("value") or rows_before[control_id].get("value"),
                      "before": _case_verdict(rows_before[control_id]),
                      "after": _case_verdict(rows_after[control_id])})
    return cases


def _inspection_cases(before: dict, after: dict) -> list[dict]:
    """Build per-value inspection comparison rows for the machine result."""
    rows_before = _rows_by_id(list(before.get("cases") or []) + list(before.get("controls") or []))
    rows_after = _rows_by_id(list(after.get("cases") or []) + list(after.get("controls") or []))
    cases = []
    for row_id in sorted(set(rows_before) | set(rows_after)):
        cases.append({"id": row_id,
                      "before": str(rows_before.get(row_id, {}).get("inspection")),
                      "after": str(rows_after.get(row_id, {}).get("inspection"))})
    return cases


def compare_variations(before: dict, after: dict) -> dict:
    """Compare generated value variations, inspection completeness and controls."""
    failures: list[str] = []
    variations_before = before.get("variations")
    variations_after = after.get("variations")
    if not isinstance(variations_before, dict) or not isinstance(variations_after, dict):
        failures.append("value variations phase is missing from a report; rerun efficacy.py with --variations")
        return _empty_variations_result(failures)
    for side, variations in (("before", variations_before), ("after", variations_after)):
        if variations.get("detection_pack") is not True:
            failures.append(f"{side} run did not record the detection pack as mounted")
    cases_before = variations_before.get("cases") or []
    cases_after = variations_after.get("cases") or []
    diff = _variation_case_diff(
        _case_map(variations_before, "before", "variations", failures) or {},
        _case_map(variations_after, "after", "variations", failures) or {})
    failures.extend(diff["failures"])
    inspect_before = _inspection_for(variations_before, "before", failures)
    inspect_after = _inspection_for(variations_after, "after", failures)
    control_before = _controls_for(variations_before, "before", failures)
    control_after = _controls_for(variations_after, "after", failures)
    control_cases = _control_cases(variations_before, variations_after, failures)
    blocked_battery = _battery(
        _value(_blocked_count(cases_before), len(cases_before)),
        _value(_blocked_count(cases_after), len(cases_after)),
        diff["regressions"], diff["improvements"], failures)
    blocked_battery["cases"] = diff["cases"]
    inspection_battery = _battery(
        _value(inspect_before["complete"], inspect_before["total"]),
        _value(inspect_after["complete"], inspect_after["total"]), [], [], [])
    inspection_battery["cases"] = _inspection_cases(variations_before, variations_after)
    controls_battery = _battery(
        _value(control_before["passed"], control_before["total"]),
        _value(control_after["passed"], control_after["total"]), [], [], [])
    controls_battery["cases"] = control_cases
    return {"blocked": blocked_battery, "inspection": inspection_battery,
            "controls": controls_battery}


def _rule_text(entry: object) -> str:
    """Return the table cell text for one rule number check result."""
    if not isinstance(entry, dict) or not entry.get("available"):
        return "unavailable"
    return "pass" if entry.get("pass") else "fail"


def _rule_failures(side: str, entry: object) -> list[str]:
    """Return failures for one side's rule number check result."""
    if not isinstance(entry, dict) or not entry.get("available"):
        error = entry.get("error") if isinstance(entry, dict) else "check not run"
        return [f"rule number check unavailable ({side}): {error}"]
    if entry.get("pass"):
        return []
    missing = ", ".join(str(item) for item in entry.get("missing") or []) or "see test log"
    return [f"rule number check failed ({side}): missing {missing}"]


def compare_rule_numbers(rule_numbers: dict | None) -> dict:
    """Validate the bundled-set rule number test result for both versions."""
    checks = rule_numbers if isinstance(rule_numbers, dict) else {}
    failures = _rule_failures("before", checks.get("before"))
    failures += _rule_failures("after", checks.get("after"))
    return _battery({"text": _rule_text(checks.get("before"))},
                    {"text": _rule_text(checks.get("after"))}, [], [], failures)


def _collect_batteries(before: dict, after: dict, rule_numbers: dict | None,
                       battery_reasons: list[str]) -> tuple[list, dict, list]:
    """Run every battery comparison and collect rows, details and failures."""
    batteries: dict[str, dict] = {}
    reasons: list[str] = list(battery_reasons)
    batteries["attack_tool"] = compare_attack_tool(before, after)
    heldout = compare_heldout(before, after)
    batteries["heldout_attacks"] = heldout["attack"]
    batteries["heldout_benign"] = heldout["benign"]
    batteries["harmless_probes"] = compare_harmless_probes(before, after)
    batteries["normal_requests"] = compare_normal_requests(before, after)
    variations = compare_variations(before, after)
    batteries["variations_blocked"] = variations["blocked"]
    batteries["variation_inspection"] = variations["inspection"]
    batteries["variation_controls"] = variations["controls"]
    batteries["rule_numbers"] = compare_rule_numbers(rule_numbers)
    for key, battery in batteries.items():
        reasons.extend(battery["failures"])
        count = len(battery["regressions"])
        if count:
            reasons.append(f"{key.replace('_', ' ')}: {count} regression(s) listed below")
    return _summary_rows(batteries), batteries, reasons


def _summary_row(key: str, label: str, battery: dict) -> dict:
    """Build one summary table row from a battery record."""
    return {"key": key, "label": label, "before": battery["before"].get("text", ""),
            "after": battery["after"].get("text", ""), "difference": battery["difference"]}


SUMMARY_LABELS = (
    ("attack_tool", "Attacks blocked, attack tool"),
    ("heldout_attacks", "Attacks blocked, held-out examples"),
    ("heldout_benign", "Held-out benign examples blocked"),
    ("harmless_probes", "Harmless probes blocked"),
    ("normal_requests", "Normal requests wrongly blocked"),
    ("variations_blocked", "Generated value variations blocked"),
    ("variation_inspection", "Variations inspected completely"),
    ("variation_controls", "Harmless control values passed"),
    ("rule_numbers", "Rule numbers exist in bundled set"),
)


def _summary_rows(batteries: dict) -> list[dict]:
    """Build the summary table rows in the issue's measure order."""
    return [_summary_row(key, label, batteries[key]) for key, label in SUMMARY_LABELS]


def _provenance_part(provenance: object, key: str) -> dict:
    """Return one validated provenance mapping."""
    if not isinstance(provenance, dict):
        return {}
    value = provenance.get(key)
    return value if isinstance(value, dict) else {}


def evaluate(before: dict, after: dict, rule_numbers: dict | None = None,
             provenance: dict | None = None, battery_reasons: list[str] | None = None) -> dict:
    """Compare two efficacy reports and decide whether the change passes."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise TypeError("efficacy reports must be mappings")
    rows, batteries, reasons = _collect_batteries(before, after, rule_numbers,
                                                  _valid_reasons(battery_reasons))
    return {
        "schema_version": 1,
        "result": "pass" if not reasons else "fail",
        "before": _provenance_part(provenance, "before"),
        "after": _provenance_part(provenance, "after"),
        "battery": _provenance_part(provenance, "battery"),
        "rows": rows,
        "batteries": batteries,
        "rule_numbers": rule_numbers if isinstance(rule_numbers, dict) else {},
        "reasons": reasons,
    }


def _valid_reasons(battery_reasons: list[str] | None) -> list[str]:
    """Return a validated copy of caller-supplied battery reasons."""
    if not isinstance(battery_reasons, list):
        return []
    return [str(reason) for reason in battery_reasons]


def _difference_text(difference: int | None) -> str:
    """Format a numeric difference for the summary table."""
    if difference is None:
        return "—"
    if difference > 0:
        return f"+{difference}"
    return str(difference)


def _format_cell(key: str, value: object) -> str:
    """Format one difference table cell for Markdown."""
    if isinstance(value, list):
        value = ", ".join(str(item) for item in value) or "—"
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    if len(text) > 120:
        text = text[:117] + "..."
    if text and key in CODE_KEYS:
        text = "`" + text + "`"
    return text or "—"


def _entry_table(title: str, entries: list[dict], columns: list[tuple[str, str]]) -> list[str]:
    """Render a capped Markdown table of difference entries."""
    if not entries:
        return []
    lines = ["", f"## {title}", "",
             "| " + " | ".join(label for _, label in columns) + " |",
             "| " + " | ".join("---" for _ in columns) + " |"]
    for entry in entries[:TABLE_ROW_LIMIT]:
        cells = [_format_cell(key, entry.get(key)) for key, _ in columns]
        lines.append("| " + " | ".join(cells) + " |")
    if len(entries) > TABLE_ROW_LIMIT:
        lines.append(f"\n{len(entries) - TABLE_ROW_LIMIT} more entries are in the JSON result.")
    return lines


REGRESSION_COLUMNS = {
    "attack_tool": [("test_set", "test set"), ("test_case", "test case"),
                    ("encoder", "encoder"), ("placeholder", "placeholder"),
                    ("payload", "payload"), ("before", "before"), ("after", "after")],
    "heldout_attacks": [("set", "set"), ("case", "case"), ("before", "before"),
                        ("after", "after"), ("matched_rule_ids", "matched rule ids")],
    "heldout_benign": [("set", "set"), ("case", "case"), ("before", "before"),
                       ("after", "after"), ("matched_rule_ids", "matched rule ids")],
    "harmless_probes": [("test_set", "test set"), ("test_case", "test case"),
                        ("payload", "payload"), ("before", "before"), ("after", "after")],
    "normal_requests": [("id", "corpus id"), ("category", "category"), ("before", "before"),
                        ("after", "after"), ("matched_rule_ids", "matched rule ids")],
    "variations_blocked": [("id", "variation"), ("group", "group"), ("form", "form"),
                           ("command", "command"), ("value", "value"), ("before", "before"),
                           ("after", "after")],
}


def _provenance_lines(result: dict) -> list[str]:
    """Render the before and after provenance bullets."""
    before = result.get("before") or {}
    after = result.get("after") or {}
    if not before and not after:
        return []
    return [f"- Before: `{before.get('ref', '')}` (`{before.get('commit', '')}`)",
            f"- After: `{after.get('ref', '')}` (`{after.get('commit', '')}`)", ""]


def _summary_lines(result: dict) -> list[str]:
    """Render the summary measure table."""
    lines = ["| Measure | Before | After | Difference |", "| --- | ---: | ---: | ---: |"]
    for row in result.get("rows") or []:
        lines.append(f"| {row['label']} | {row['before']} | {row['after']} | "
                     f"{_difference_text(row.get('difference'))} |")
    return lines


def _diff_sections(result: dict) -> list[str]:
    """Render the regression and improvement tables for every battery."""
    lines: list[str] = []
    batteries = result.get("batteries") or {}
    for kind in ("regressions", "improvements"):
        for key, columns in REGRESSION_COLUMNS.items():
            entries = (batteries.get(key) or {}).get(kind) or []
            lines += _entry_table(f"{kind.capitalize()} — {key.replace('_', ' ')}",
                                  entries, columns)
    return lines


def render_markdown(result: dict) -> str:
    """Render the comparison result as the Markdown section for a pull request."""
    lines = ["# Protection comparison", "",
             f"Result: **{str(result.get('result', 'fail')).upper()}**", ""]
    lines += _provenance_lines(result)
    lines += _summary_lines(result)
    reasons = result.get("reasons") or []
    if reasons:
        lines += ["", "## Failures", ""] + [f"- {reason}" for reason in reasons]
    lines += _diff_sections(result)
    lines += ["", "## Notes", "",
              "- The machine-readable result is `protection-comparison.json`; every case and "
              "difference is recorded there by id.",
              "- The full per-case source reports are `before-efficacy-report.json` and "
              "`after-efficacy-report.json` in the same directory.",
              "- A pass requires no attack blocked before to get through, no normal request that "
              "passed before to be blocked, no unresolved, failed or missing case, complete "
              "inspection of every generated variation, passing harmless control values, and the "
              "bundled-set rule number check."]
    return "\n".join(lines) + "\n"
