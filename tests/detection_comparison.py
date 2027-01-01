#!/usr/bin/env python3
"""Request-by-request comparison of detection between two Aegis builds (#1265).

``tests/efficacy.py --request-records FILE`` writes one snapshot per image:
every GoTestWAF, legitimate-corpus and held-out request with its decision,
matched rules, anomaly score and inspection state under a stable name.
``tests/compare-detection.py`` runs the harness for two images and passes the
two snapshots to this module. The comparison passes only when every request
matches:

- identical requests give no difference;
- a request present on only one side is a difference;
- a request whose inspection did not run is a difference, also when both sides
  record the same missing inspection;
- a differing decision, matched-rule set, anomaly score or inspection state
  is a difference;
- a difference passes only when its stable request name is in the explicit
  intended-differences list.

Random values such as request IDs, timestamps and image tags are never
compared. The JSON result carries every difference by request; the renderer
produces the Markdown report.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, NamedTuple

SCHEMA_VERSION = 1
INSPECTION_NOT_RUN = frozenset({"", "not_inspected", "busy", "error"})


class Result(NamedTuple):
    """Return matrix for fallible helpers."""

    status: bool
    output: Any = None
    error: str | None = None


def _mapping(value: object) -> dict:
    """Return a value as a dictionary, empty when it is not one."""
    return value if isinstance(value, dict) else {}


def _decision_from_event(event: dict) -> str:
    """Map one Aegis stdout security event to its decision."""
    action = str(event.get("action") or "")
    kind = str(event.get("event") or "")
    if action == "blocked" or kind == "waf_block":
        return "blocked"
    if action == "observed" or kind == "waf_observe":
        return "observed"
    return "allowed"


def _row_has_match(row: dict) -> bool:
    """Report whether one access-log row recorded any rule or signal match."""
    managed = _mapping(row.get("managed_signatures"))
    if managed.get("rule_ids"):
        return True
    if row.get("signals"):
        return True
    return any(isinstance(result, dict) and result.get("result") == "matched"
               for result in row.get("rule_results") or [])


def _decision_from_row(row: dict) -> str:
    """Map one access-log row to its decision when no stdout event is available."""
    if row.get("blocked"):
        return "blocked"
    if _row_has_match(row):
        return "observed"
    return "allowed"


def _append_rule(triggers: list[str], value: str) -> None:
    """Append one rule trigger when it is not already listed."""
    if value not in triggers:
        triggers.append(value)


def _add_rule_results(triggers: list[str], results: object) -> None:
    """Add the matched custom rules of an access-log row to its triggers."""
    for result in results or []:
        if isinstance(result, dict) and result.get("result") == "matched":
            _append_rule(triggers, f"custom:{result.get('rule_id')}")


def _add_network_rule(triggers: list[str], row: dict) -> None:
    """Add the network-access decision of an access-log row to its triggers."""
    network = _mapping(row.get("network_access"))
    if network.get("decision") and (network.get("blocked") or network.get("would_block")
                                    or network.get("bypass_waf")):
        _append_rule(triggers, f"network:{network['decision']}")


def _rules_from_row(row: dict) -> list[str]:
    """Rebuild the rule_triggered list from an access-log row."""
    triggers: list[str] = []
    _add_rule_results(triggers, row.get("rule_results"))
    managed = _mapping(row.get("managed_signatures"))
    for rule_id in managed.get("rule_ids") or []:
        _append_rule(triggers, f"crs:{rule_id}")
    for signal in row.get("signals") or []:
        _append_rule(triggers, f"signal:{signal}")
    _add_network_rule(triggers, row)
    inspection = str(managed.get("inspection") or "")
    if inspection and inspection != "complete":
        _append_rule(triggers, f"inspection:{inspection}")
    if row.get("blocked") and not triggers:
        _append_rule(triggers, "waf:unspecified")
    return sorted(set(triggers))


def _state_from_sources(event: dict | None, row: dict | None) -> tuple[str, list[str]]:
    """Return decision and matched rules from the event, else the access-log row."""
    if event is not None:
        return _decision_from_event(event), sorted({str(rule) for rule in event.get("rule_triggered") or []})
    if row is not None:
        return _decision_from_row(row), _rules_from_row(row)
    return "not_inspected", []


def _score_and_inspection(row: dict | None) -> tuple[int | None, str]:
    """Return the anomaly score and inspection state recorded for one row."""
    if row is None:
        return None, "not_inspected"
    managed = _mapping(row.get("managed_signatures"))
    score = managed.get("anomaly_score")
    return (int(score) if score is not None else None), str(managed.get("inspection") or "")


def build_record(event: dict | None, row: dict | None, status: int | None = None) -> dict:
    """Build one snapshot record from an Aegis event and access-log row."""
    safe_event = event if isinstance(event, dict) else None
    safe_row = row if isinstance(row, dict) else None
    decision, matched_rules = _state_from_sources(safe_event, safe_row)
    score, inspection = _score_and_inspection(safe_row)
    return {"decision": decision, "matched_rules": matched_rules,
            "score": score, "inspection": inspection, "status": status}


def is_not_inspected(record: dict) -> bool:
    """Report whether one snapshot record shows the request was not inspected."""
    inspection = record.get("inspection")
    return (record.get("decision") == "not_inspected" or inspection is None
            or str(inspection) in INSPECTION_NOT_RUN)


def _normalize_rules(record: dict) -> list[str]:
    """Return a record's matched rules as a sorted, unique list of text."""
    return sorted({str(rule) for rule in record.get("matched_rules") or []})


def _differing_kinds(left: dict, right: dict) -> list[str]:
    """List the compared fields that differ between two records for one request."""
    kinds: list[str] = []
    if left.get("decision") != right.get("decision"):
        kinds.append("decision")
    if _normalize_rules(left) != _normalize_rules(right):
        kinds.append("matched_rules")
    if left.get("score") != right.get("score"):
        kinds.append("score")
    left_missing, right_missing = is_not_inspected(left), is_not_inspected(right)
    if not (left_missing and right_missing) and left.get("inspection") != right.get("inspection"):
        kinds.append("inspection")
    if left_missing or right_missing:
        kinds.append("not_inspected")
    return kinds


def _record_summary(record: dict | None) -> dict | None:
    """Return the compared fields of one record for the difference entry."""
    if record is None:
        return None
    summary = {"decision": record.get("decision"),
               "matched_rules": _normalize_rules(record),
               "score": record.get("score"),
               "inspection": record.get("inspection"),
               "status": record.get("status")}
    return summary


def _record_set(name: str, left: dict | None, right: dict | None) -> str:
    """Return the request set for one stable request name."""
    for record in (left, right):
        if record is not None and record.get("set"):
            return str(record["set"])
    return name.split("/", 1)[0] if "/" in name else "unknown"


def _difference_entry(name: str, left: dict | None, right: dict | None,
                      kinds: list[str], intended: bool) -> dict:
    """Build one per-request difference entry for the comparison result."""
    return {
        "name": name,
        "set": _record_set(name, left, right),
        "kinds": kinds,
        "intended": intended,
        "before": _record_summary(left),
        "after": _record_summary(right),
    }


def _snapshot_requests(snapshot: dict) -> dict:
    """Return a snapshot's request mapping after validating its shape."""
    requests = snapshot.get("requests")
    if not isinstance(requests, dict):
        raise ValueError("snapshot requests must be a mapping")
    return requests


def _data_reasons(before: dict, after: dict) -> list[str]:
    """Return a failure reason when the snapshots were recorded on different data."""
    if "data" not in before or "data" not in after:
        return []
    if before.get("data") != after.get("data"):
        return ["the request data (corpus or held-out sets) differs between the two snapshots"]
    return []


def _by_set_counts(before: dict, after: dict, differences: list[dict]) -> dict[str, dict]:
    """Count compared requests and differences per request set."""
    counts: dict[str, dict[str, int]] = {}
    before_requests, after_requests = _snapshot_requests(before), _snapshot_requests(after)
    for name in sorted(set(before_requests) | set(after_requests)):
        left, right = before_requests.get(name), after_requests.get(name)
        key = _record_set(name, left, right)
        bucket = counts.setdefault(key, {"requests": 0, "differences": 0})
        bucket["requests"] += 1
    for entry in differences:
        counts.setdefault(entry["set"], {"requests": 0, "differences": 0})["differences"] += 1
    return counts


def _provenance(snapshot: dict) -> dict:
    """Return the image provenance block of one snapshot."""
    return {"image": _mapping(snapshot.get("image")),
            "requests": len(_snapshot_requests(snapshot))}


def _collect_differences(before_requests: dict, after_requests: dict,
                         intended_names: set[str]) -> tuple[list[dict], set[str]]:
    """Compare every request name and return the differences and used intended names."""
    differences: list[dict] = []
    used_intended: set[str] = set()
    for name in sorted(set(before_requests) | set(after_requests)):
        left, right = before_requests.get(name), after_requests.get(name)
        kinds = ["missing"] if left is None or right is None else _differing_kinds(left, right)
        if not kinds:
            continue
        is_intended = name in intended_names
        if is_intended:
            used_intended.add(name)
        differences.append(_difference_entry(name, left, right, kinds, is_intended))
    return differences, used_intended


def _left_out(snapshot: dict) -> list:
    """Return the left-out parts recorded on one snapshot."""
    value = snapshot.get("left_out")
    return value if isinstance(value, list) else []


def compare_snapshots(before: dict, after: dict, intended: set[str] | list[str] | None = None) -> dict:
    """Compare two request snapshots and decide whether they match."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise TypeError("snapshots must be mappings")
    before_requests, after_requests = _snapshot_requests(before), _snapshot_requests(after)
    intended_names = set(intended or [])
    differences, used_intended = _collect_differences(before_requests, after_requests, intended_names)
    reasons = _data_reasons(before, after)
    left_out_before, left_out_after = _left_out(before), _left_out(after)
    if left_out_before != left_out_after:
        reasons.append("the left out parts differ between the two snapshots")
    unintended = [entry for entry in differences if not entry["intended"]]
    left_out = (left_out_before if left_out_before == left_out_after
                else {"before": left_out_before, "after": left_out_after})
    return {
        "schema_version": SCHEMA_VERSION,
        "result": "pass" if not unintended and not reasons else "fail",
        "before": _provenance(before),
        "after": _provenance(after),
        "total_requests": len(set(before_requests) | set(after_requests)),
        "counts": {"differences": len(differences),
                   "intended": len(differences) - len(unintended),
                   "unintended": len(unintended)},
        "by_set": _by_set_counts(before, after, differences),
        "differences": differences,
        "left_out": left_out,
        "unused_intended": sorted(intended_names - used_intended),
        "reasons": reasons,
    }


def gotestwaf_request_total(report: dict) -> int:
    """Return how many test requests GoTestWAF's own report counted as sent.

    Both the attack and the benign-probe sets are counted: GoTestWAF sends
    every counted test once, so a complete recording captures exactly this
    many requests.
    """
    summary = _mapping(report.get("summary"))
    total = 0
    for key in ("true_positive_tests", "true_negative_tests"):
        total += int(_mapping(_mapping(summary.get(key)).get("summary")).get("total_sent") or 0)
    return total


def gotestwaf_capture_problem(captured: int, report: dict) -> str:
    """Return why a recorded GoTestWAF snapshot is incomplete, or "" when complete.

    A request the recorder did not capture is absent from the snapshot, so a
    detection change on exactly that request would pass as no difference.
    """
    expected = gotestwaf_request_total(report)
    if captured == expected:
        return ""
    return (f"the GoTestWAF recorder captured {captured} requests but GoTestWAF counted "
            f"{expected} sent ({captured - expected:+d}); a request missing from the snapshot "
            "cannot be compared")


def load_snapshot(path: Path) -> Result:
    """Load and validate one detection snapshot JSON file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return Result(False, None, f"cannot read {path}: {error}")
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        return Result(False, None, f"{path} is not a detection snapshot (schema_version {SCHEMA_VERSION})")
    if not isinstance(data.get("requests"), dict):
        return Result(False, None, f"{path} has no request records")
    return Result(True, data, None)


def parse_intended(path: Path) -> Result:
    """Read an intended-differences file: one stable request name per line."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        return Result(False, None, f"cannot read intended differences {path}: {error}")
    names = {line.strip() for line in lines
             if line.strip() and not line.strip().startswith("#")}
    return Result(True, names, None)


def _format_cell(value: object) -> str:
    """Format one Markdown table cell with pipes and newlines escaped."""
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    if len(text) > 160:
        text = text[:157] + "..."
    return text or "-"


def _format_side(summary: dict | None) -> str:
    """Format one side's compared fields for the Markdown table."""
    if summary is None:
        return "missing"
    rules = ", ".join(summary.get("matched_rules") or []) or "none"
    score = "none" if summary.get("score") is None else str(summary["score"])
    inspection = summary.get("inspection") or "none"
    return (f"decision={summary.get('decision')} rules=[{rules}] "
            f"score={score} inspection={inspection}")


def _image_line(label: str, provenance: object) -> str:
    """Format one build's image provenance line."""
    block = _mapping(provenance)
    image = _mapping(block.get("image"))
    tag = image.get("tag") or "unknown"
    image_id = image.get("id") or "unknown"
    revision = image.get("source_revision") or "unknown"
    return (f"- {label}: `{tag}` (`{image_id}`), source revision `{revision}`, "
            f"{block.get('requests', 0)} requests")


def _by_set_lines(result: dict) -> list[str]:
    """Render the per-set request and difference table."""
    lines = ["", "| Set | Requests | Differences |", "| --- | ---: | ---: |"]
    for name, bucket in sorted(_mapping(result.get("by_set")).items()):
        lines.append(f"| {_format_cell(name)} | {bucket.get('requests', 0)} | "
                     f"{bucket.get('differences', 0)} |")
    return lines


def _difference_lines(differences: list[dict]) -> list[str]:
    """Render the per-request difference table."""
    lines = ["", f"## Differences ({len(differences)})", ""]
    if not differences:
        return lines + ["No differences."]
    lines += ["| request | set | fields | before | after | intended |",
              "| --- | --- | --- | --- | --- | --- |"]
    for entry in differences:
        lines.append("| " + " | ".join((
            _format_cell(entry.get("name")), _format_cell(entry.get("set")),
            _format_cell(", ".join(entry.get("kinds") or [])),
            _format_cell(_format_side(entry.get("before"))),
            _format_cell(_format_side(entry.get("after"))),
            "yes" if entry.get("intended") else "no",
        )) + " |")
    return lines


def _extra_lines(result: dict) -> list[str]:
    """Render failure reasons and unused intended names when present."""
    lines: list[str] = []
    reasons = result.get("reasons") or []
    if reasons:
        lines += ["", "## Failure reasons", ""] + [f"- {reason}" for reason in reasons]
    unused = result.get("unused_intended") or []
    if unused:
        lines += ["", "Intended names that matched no difference: "
                  + ", ".join(f"`{name}`" for name in unused) + "."]
    return lines


def _left_out_lines(result: dict) -> list[str]:
    """Render the parts left out on both builds, never counted as passed."""
    value = result.get("left_out")
    entries = []
    if isinstance(value, dict):
        entries = list(value.get("before") or []) + list(value.get("after") or [])
    elif isinstance(value, list):
        entries = list(value)
    seen = set()
    lines = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("part")), str(item.get("reason")))
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"- `{key[0]}`: {key[1]}")
    if not lines:
        return []
    return ["", "## Left out (not counted as passed)", ""] + lines


def render_markdown(result: dict) -> str:
    """Render the comparison result as a Markdown report."""
    counts = _mapping(result.get("counts"))
    lines = ["# Detection comparison", "",
             f"Result: **{str(result.get('result', 'fail')).upper()}**", "",
             _image_line("Before", result.get("before")),
             _image_line("After", result.get("after")), "",
             f"Requests compared: **{result.get('total_requests', 0)}** — differences: "
             f"**{counts.get('differences', 0)}** (intended {counts.get('intended', 0)}, "
             f"unintended {counts.get('unintended', 0)})"]
    lines += _by_set_lines(result)
    lines += _difference_lines(result.get("differences") or [])
    lines += _extra_lines(result)
    lines += _left_out_lines(result)
    lines += ["", "## Notes", "",
              "- Requests are named by stable name: `legit/<corpus id>`, "
              "`heldout/<set>/<case id>` or `gotestwaf/<test hash>`.",
              "- Random parts such as request IDs, timestamps and image tags are not compared.",
              "- A request missing on one side or not inspected is a difference; so is a differing "
              "decision, matched-rule set, anomaly score or inspection state.",
              "- Named intended differences are listed and do not fail the comparison."]
    return "\n".join(lines) + "\n"
