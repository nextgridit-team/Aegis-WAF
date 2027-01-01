#!/usr/bin/env python3
"""Build the paste-ready before/after sections for an inspection change (#1266).

``tests/compare-inspection-change.py`` runs the normal-traffic image
comparison, the inspection-heavy and hostile traffic comparison and the
request-by-request detection comparison for the same before and after builds,
then hands their results to this module. The public sections keep no case
names:

- ``## Speed, before and after`` reports each benchmark's own figures of both
  builds side by side and the stored-baseline grading of the traffic
  benchmarks;
- ``## Detection for each request, before and after`` reports request and
  difference counts per set, counts per compared field and an anonymous list
  of the differences the author must explain.

The full per-case listing is rendered separately for private attachment.
"""
from __future__ import annotations

from typing import Any

DEPENDENCIES: list[str] = []

SCHEMA_VERSION = 1
SPEED_HEADING = "## Speed, before and after"
DETECTION_HEADING = "## Detection for each request, before and after"
NORMAL_METRICS: tuple[str, ...] = ("requests_per_second", "mean_ms", "p50_ms", "p95_ms", "p99_ms")
DIFFERENCE_FIELDS: tuple[str, ...] = ("decision", "matched_rules", "score", "inspection",
                                      "missing", "not_inspected")
SET_LABELS: dict[str, str] = {"gotestwaf": "Attack (GoTestWAF)", "legit": "Legitimate",
                              "heldout": "Held-out"}
SET_ORDER: tuple[str, ...] = ("gotestwaf", "legit", "heldout")


def _mapping(value: Any) -> dict:
    """Return a value as a dictionary, empty when it is not one."""
    return value if isinstance(value, dict) else {}


def _normalize_left_out(value: Any) -> list[dict]:
    """Return left-out entries as a deduplicated list of part and reason pairs."""
    entries: list = []
    if isinstance(value, dict):
        entries = list(value.get("before") or []) + list(value.get("after") or [])
    elif isinstance(value, list):
        entries = list(value)
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("part")), str(item.get("reason")))
        if key in seen:
            continue
        seen.add(key)
        out.append({"part": key[0], "reason": key[1]})
    return out


def _left_out_lines(value: Any) -> list[str]:
    """Render the parts left out on both builds, never counted as passed."""
    entries = _normalize_left_out(value)
    if not entries:
        return []
    return (["", "### Left out (not counted as passed)", ""]
            + [f"- `{item['part']}`: {item['reason']}" for item in entries])


def _list(value: Any) -> list:
    """Return a value as a list, empty when it is not one."""
    return value if isinstance(value, list) else []


def _cell(value: Any) -> str:
    """Format one Markdown table cell with pipes and newlines escaped."""
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return text or "-"


def _number(value: Any) -> str:
    """Format a number for a table cell, or a dash when it is absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "-"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _percent(value: Any) -> str:
    """Format a signed percentage change, or a dash when it is absent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "-"
    return f"{value:+.2f}%"


def _range_text(entry: dict, side: str) -> str:
    """Format a median's sample range beside it when the entry records one."""
    span = entry.get(f"{side}_range")
    if isinstance(span, (list, tuple)) and len(span) == 2:
        return f" ({span[0]}-{span[1]})"
    return ""


def _change_text(entry: Any) -> str:
    """Format one before-to-after change entry."""
    item = _mapping(entry)
    before, after, change = item.get("before"), item.get("after"), item.get("change_pct")
    if before is None and after is None:
        return "missing"
    suffix = f" ({change:+.1f}%)" if isinstance(change, (int, float)) \
        and not isinstance(change, bool) else ""
    return (f"{_number(before)}{_range_text(item, 'before')} -> "
            f"{_number(after)}{_range_text(item, 'after')}{suffix}")


def _baseline_value(reference: dict | None, key: str, entry: Any) -> str:
    """Format a stored baseline value beside the before-to-after change."""
    base = _number(_mapping(reference).get(key)) if reference is not None else "-"
    return f"{base}; {_change_text(entry)}"


def _normal_lines(normal: dict) -> list[str]:
    """Render the normal-traffic side-by-side table."""
    thresholds = _mapping(normal.get("thresholds"))
    slowdown = thresholds.get("slowdown")
    margin = f"{float(slowdown) * 100:.0f}%" \
        if isinstance(slowdown, (int, float)) and not isinstance(slowdown, bool) \
        else "the configured margin"
    lines = [
        "", "### Normal traffic (small and large requests, no attacks)", "",
        f"Result: **{str(normal.get('result', 'fail')).upper()}**; allowed throughput drop and "
        f"latency growth: {margin}.", "",
        "| Phase | Repeat | Workload | Metric | Before | After | Change | Allowed |",
        "| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for row in _list(normal.get("rows")):
        item = _mapping(row)
        metrics = _mapping(item.get("metrics"))
        for metric in NORMAL_METRICS:
            record = _mapping(metrics.get(metric))
            lines.append(
                f"| {_cell(item.get('phase'))} | {_cell(item.get('repeat'))} | "
                f"{_cell(item.get('workload'))} | {metric} | "
                f"{_number(record.get('base'))}{_range_text(record, 'base')} | "
                f"{_number(record.get('after'))}{_range_text(record, 'after')} | "
                f"{_percent(record.get('change_percent'))} | "
                f"{_number(record.get('allowed'))} |")
    return lines


def _reference_rows(baseline: dict) -> dict[tuple[str, str], dict]:
    """Index the stored baseline inspection rows by variant and workload."""
    rows = _list(_mapping(baseline.get("inspection")).get("reference_rows"))
    index: dict[tuple[str, str], dict] = {}
    for row in rows:
        item = _mapping(row)
        index[(str(item.get("variant")), str(item.get("workload")))] = item
    return index


def _inspection_lines(traffic: dict, baseline: dict) -> list[str]:
    """Render the inspection-heavy traffic table with its stored baseline."""
    references = _reference_rows(baseline)
    lines = [
        "", "### Inspection-heavy traffic", "",
        "Each cell is `stored baseline; before -> after`.", "",
        "| Variant | Workload | Req/s per core | p50 ms | p99 ms | Allocated B/req |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for row in _list(traffic.get("inspection")):
        item = _mapping(row)
        key = (str(item.get("variant")), str(item.get("workload")))
        reference = references.get(key)
        lines.append(
            f"| {_cell(item.get('variant'))} | {_cell(item.get('workload'))} | "
            f"{_baseline_value(reference, 'per_core_requests_per_second', item.get('per_core_requests_per_second'))} | "
            f"{_baseline_value(reference, 'p50_ms', item.get('p50_ms'))} | "
            f"{_baseline_value(reference, 'p99_ms', item.get('p99_ms'))} | "
            f"{_baseline_value(reference, 'allocated_bytes_per_request', item.get('allocated_bytes_per_request'))} |")
    return lines


def _hostile_lines(traffic: dict, baseline: dict) -> list[str]:
    """Render the hostile-traffic comparison table with its stored baseline."""
    stored = _mapping(baseline.get("hostile"))
    visitor = _mapping(stored.get("baseline"))
    lines = ["", "### Hostile traffic with normal visitors at the same time", ""]
    if visitor:
        lines += [
            f"Stored baseline visitor p50/p99: {_number(visitor.get('p50_ms'))} / "
            f"{_number(visitor.get('p99_ms'))} ms; normal ceiling "
            f"{_number(stored.get('normal_ceiling_ms'))} ms.", ""]
    lines += [
        "| Phase | Correct during | During p99 ms | Recovery s | CPU ms/request | CPU ms/KB | "
        "Peak RSS MB | Uninspected before/after | Crashed before/after |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for row in _list(traffic.get("hostile")):
        item = _mapping(row)
        uninspected = _mapping(item.get("uninspected"))
        crashed = _mapping(item.get("replica_crashed"))
        lines.append(
            f"| {_cell(item.get('id'))} | {_change_text(item.get('correct_ratio_during'))} | "
            f"{_change_text(item.get('p99_ms_during'))} | {_change_text(item.get('recovery_seconds'))} | "
            f"{_change_text(item.get('aegis_cpu_ms_per_attack_request'))} | "
            f"{_change_text(item.get('aegis_cpu_ms_per_attack_kb'))} | "
            f"{_change_text(item.get('peak_rss_mb'))} | "
            f"{uninspected.get('before')}/{uninspected.get('after')} | "
            f"{crashed.get('before')}/{crashed.get('after')} |")
    return lines


def _baseline_lines(traffic: dict, baseline: dict) -> list[str]:
    """Render the stored-baseline grading of both traffic benchmark runs."""
    file_name = baseline.get("file") or _mapping(traffic.get("before")).get("baseline") \
        or "not recorded"
    date = baseline.get("date") or "not recorded"
    revision = baseline.get("source_revision") or "not recorded"
    lines = ["", "### Stored baseline comparison", "",
             f"Pass marks: `{_cell(file_name)}` (recorded {_cell(date)}, "
             f"revision `{_cell(revision)}`)."]
    for side in ("before", "after"):
        grading = _mapping(_mapping(traffic.get("grading")).get(side))
        hard = _list(grading.get("hard_failures"))
        marks = _list(grading.get("mark_failures"))
        lines.append(f"- {side.capitalize()}: {len(hard)} hard failures, "
                     f"{len(marks)} pass-mark failures.")
        for failure in hard + marks:
            lines.append(f"  - {_cell(failure)}")
    return lines


def _speed_result(normal: dict, traffic: dict) -> dict:
    """Decide whether the speed families are acceptable."""
    reasons: list[str] = []
    if normal.get("result") == "disturbed":
        reasons.append("normal traffic: measurement disturbed"
                       + (f" ({normal.get('reason')})" if normal.get("reason") else ""))
    elif normal.get("result") != "pass":
        reasons.append(f"normal traffic: {len(_list(normal.get('regressions')))} clear slowdowns")
    if traffic.get("result") == "disturbed":
        reasons.append("traffic: measurement disturbed"
                       + (f" ({traffic.get('reason')})" if traffic.get("reason") else ""))
    for side in ("before", "after"):
        grading = _mapping(_mapping(traffic.get("grading")).get(side))
        hard = _list(grading.get("hard_failures"))
        marks = _list(grading.get("mark_failures"))
        if hard:
            reasons.append(f"{side} traffic: {len(hard)} hard failures")
        if marks:
            reasons.append(f"{side} traffic: {len(marks)} pass-mark failures")
    return {"result": "pass" if not reasons else "fail", "reasons": reasons}


def _image_text(block: Any) -> str:
    """Format one build's image tag, image id and source revision."""
    item = _mapping(block)
    tag = _cell(item.get("image") or item.get("tag"))
    image_id = _cell(item.get("image_id") or item.get("id"))
    revision = _cell(item.get("source_revision"))
    return f"`{tag}` (`{image_id}`), source revision `{revision}`"


def _speed_provenance(traffic: dict) -> list[str]:
    """Render the build and host lines of the speed section."""
    before = _mapping(traffic.get("before"))
    after = _mapping(traffic.get("after"))
    host = _mapping(after.get("host"))
    return [
        f"- Mode: {_cell(traffic.get('mode') or 'unknown')}",
        f"- Host: {_cell(host.get('cpu_model'))}, {_cell(host.get('available_cpus'))} CPUs, "
        f"{_cell(host.get('platform'))}",
        f"- Before: {_image_text(before)}",
        f"- After: {_image_text(after)}",
    ]


def _speed_section(speed: dict) -> str:
    """Render the complete speed section."""
    normal = _mapping(speed.get("normal"))
    traffic = _mapping(speed.get("traffic"))
    baseline = _mapping(speed.get("stored_baseline"))
    result = str(speed.get("result") or "fail")
    lines = [SPEED_HEADING, "", *_speed_provenance(traffic), "",
             f"Result: **{result.upper()}**"]
    for reason in _list(speed.get("reasons")):
        lines.append(f"- {reason}")
    lines += _normal_lines(normal)
    lines += _inspection_lines(traffic, baseline)
    lines += _hostile_lines(traffic, baseline)
    lines += _baseline_lines(traffic, baseline)
    lines += _left_out_lines(speed.get("left_out"))
    return "\n".join(lines)


def _side_summary(summary: Any) -> dict | None:
    """Return the compared fields of one request side, without its name."""
    if not isinstance(summary, dict):
        return None
    return {
        "decision": summary.get("decision"),
        "matched_rules": sorted({str(rule) for rule in summary.get("matched_rules") or []}),
        "score": summary.get("score"),
        "inspection": summary.get("inspection"),
        "status": summary.get("status"),
    }


def _difference_fields(differences: list) -> dict[str, int]:
    """Count how many differences each compared field changed."""
    counts = {field: 0 for field in DIFFERENCE_FIELDS}
    for entry in differences:
        for kind in _list(_mapping(entry).get("kinds")):
            counts[str(kind)] = counts.get(str(kind), 0) + 1
    return counts


def _set_counts(detection: dict, differences: list) -> dict[str, dict]:
    """Count requests, differences, intended and unintended entries per set."""
    by_set: dict[str, dict] = {}
    for name, bucket in _mapping(detection.get("by_set")).items():
        counts = _mapping(bucket)
        by_set[str(name)] = {"requests": int(counts.get("requests", 0)),
                             "differences": int(counts.get("differences", 0)),
                             "intended": 0, "unintended": 0}
    for entry in differences:
        item = _mapping(entry)
        set_name = str(item.get("set") or "unknown")
        bucket = by_set.setdefault(set_name, {"requests": 0, "differences": 0,
                                              "intended": 0, "unintended": 0})
        bucket["intended" if bool(item.get("intended")) else "unintended"] += 1
    return by_set


def _public_difference(index: int, entry: Any) -> dict:
    """Return one difference entry without its request or case name."""
    item = _mapping(entry)
    return {
        "index": index,
        "set": str(item.get("set") or "unknown"),
        "kinds": [str(kind) for kind in _list(item.get("kinds"))],
        "intended": bool(item.get("intended")),
        "before": _side_summary(item.get("before")),
        "after": _side_summary(item.get("after")),
    }


def detection_summary(detection: dict) -> dict:
    """Return the public detection summary without any request or case name."""
    if not isinstance(detection, dict):
        raise ValueError("detection result must be a mapping")
    differences = _list(detection.get("differences"))
    by_set = _set_counts(detection, differences)
    public_differences = [_public_difference(index, entry)
                          for index, entry in enumerate(differences, start=1)]
    counts = _mapping(detection.get("counts"))
    return {
        "schema_version": int(detection.get("schema_version") or SCHEMA_VERSION),
        "result": str(detection.get("result") or "fail"),
        "before": _mapping(detection.get("before")),
        "after": _mapping(detection.get("after")),
        "total_requests": int(detection.get("total_requests") or 0),
        "counts": {"differences": int(counts.get("differences") or len(differences)),
                   "intended": int(counts.get("intended") or 0),
                   "unintended": int(counts.get("unintended") or 0)},
        "by_set": by_set,
        "difference_fields": _difference_fields(differences),
        "differences": public_differences,
        "left_out": _normalize_left_out(detection.get("left_out")),
        "unused_intended": len(_list(detection.get("unused_intended"))),
        "reasons": [str(reason) for reason in _list(detection.get("reasons"))],
    }


def _set_label(name: str) -> str:
    """Return the public display label of one request set."""
    return SET_LABELS.get(name, name or "unknown")


def _ordered_sets(by_set: dict) -> list[str]:
    """Return the set keys in display order, unknown sets alphabetically after."""
    ordered = [name for name in SET_ORDER if name in by_set]
    ordered += sorted(name for name in by_set if name not in SET_ORDER)
    return ordered


def _format_side(summary: dict | None) -> str:
    """Format one side's compared fields for a table cell."""
    if summary is None:
        return "missing"
    rules = ", ".join(summary.get("matched_rules") or []) or "none"
    score = summary.get("score")
    score_text = "none" if score is None else str(score)
    inspection = summary.get("inspection") or "none"
    return (f"decision={summary.get('decision')} rules=[{rules}] score={score_text} "
            f"inspection={inspection}")


def _detection_provenance(summary: dict) -> list[str]:
    """Render the build lines of the detection section."""
    lines = []
    for label in ("before", "after"):
        block = _mapping(summary.get(label))
        lines.append(f"- {label.capitalize()}: {_image_text(block.get('image'))}, "
                     f"{_cell(block.get('requests'))} requests")
    return lines


def _detection_set_lines(summary: dict) -> list[str]:
    """Render the per-set request and difference counts."""
    by_set = _mapping(summary.get("by_set"))
    lines = ["", "| Set | Requests | Differences | Intended | Unintended |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for name in _ordered_sets(by_set):
        bucket = _mapping(by_set.get(name))
        lines.append(f"| {_cell(_set_label(name))} | {bucket.get('requests', 0)} | "
                     f"{bucket.get('differences', 0)} | {bucket.get('intended', 0)} | "
                     f"{bucket.get('unintended', 0)} |")
    return lines


def _detection_field_lines(summary: dict) -> list[str]:
    """Render the count of differences per compared field."""
    fields = _mapping(summary.get("difference_fields"))
    names = list(DIFFERENCE_FIELDS) + sorted(name for name in fields
                                             if name not in DIFFERENCE_FIELDS)
    lines = ["", "| Field | Differences |", "| --- | ---: |"]
    for name in names:
        lines.append(f"| {_cell(name)} | {fields.get(name, 0)} |")
    return lines


def _detection_difference_lines(summary: dict) -> list[str]:
    """Render the anonymous list of differences the author must explain."""
    differences = _list(summary.get("differences"))
    lines = ["", f"### Differences to explain ({len(differences)})", ""]
    if not differences:
        return lines + ["No differences."]
    lines += ["| # | Set | Fields | Before | After | Intended |",
              "| ---: | --- | --- | --- | --- | --- |"]
    for entry in differences:
        item = _mapping(entry)
        kinds = ", ".join(str(kind) for kind in _list(item.get("kinds")))
        lines.append(f"| {item.get('index')} | {_cell(_set_label(str(item.get('set') or 'unknown')))} | "
                     f"{_cell(kinds)} | {_cell(_format_side(item.get('before')))} | "
                     f"{_cell(_format_side(item.get('after')))} | "
                     f"{'yes' if item.get('intended') else 'no'} |")
    return lines


def _detection_section(summary: dict) -> str:
    """Render the complete detection section."""
    counts = _mapping(summary.get("counts"))
    lines = [DETECTION_HEADING, ""]
    lines += _detection_provenance(summary)
    lines += ["",
              f"Requests compared: **{summary.get('total_requests', 0)}** — differences: "
              f"**{counts.get('differences', 0)}** (intended {counts.get('intended', 0)}, "
              f"unintended {counts.get('unintended', 0)})",
              f"Result: **{str(summary.get('result', 'fail')).upper()}**"]
    for reason in _list(summary.get("reasons")):
        lines.append(f"- {reason}")
    if int(summary.get("unused_intended") or 0):
        lines.append(f"- Intended names that matched no difference: {summary.get('unused_intended')}")
    lines += _detection_set_lines(summary)
    lines += _detection_field_lines(summary)
    lines += _left_out_lines(summary.get("left_out"))
    lines += _detection_difference_lines(summary)
    return "\n".join(lines)


def build_public_result(normal: dict, traffic: dict, detection: dict,
                        baseline: dict | None = None) -> dict:
    """Build the public combined result from the three comparison results."""
    for label, value in (("normal speed", normal), ("traffic", traffic), ("detection", detection)):
        if not isinstance(value, dict):
            raise ValueError(f"{label} result must be a mapping")
    stored = dict(baseline) if isinstance(baseline, dict) else {}
    stored.setdefault("file", _mapping(traffic.get("before")).get("baseline") or "not recorded")
    speed_outcome = _speed_result(normal, traffic)
    detection_outcome = detection_summary(detection)
    speed_left_out = _normalize_left_out(_normalize_left_out(normal.get("left_out"))
                                         + _normalize_left_out(traffic.get("left_out")))
    passed = speed_outcome["result"] == "pass" and detection_outcome["result"] == "pass"
    return {
        "schema_version": SCHEMA_VERSION,
        "result": "pass" if passed else "fail",
        "speed": {"result": speed_outcome["result"], "reasons": speed_outcome["reasons"],
                  "left_out": speed_left_out, "normal": normal, "traffic": traffic,
                  "stored_baseline": stored},
        "detection": detection_outcome,
    }


def render_sections(public: dict) -> str:
    """Render both paste-ready sections without any request or case name."""
    if not isinstance(public, dict):
        raise ValueError("comparison result must be a mapping")
    speed = _mapping(public.get("speed"))
    detection = _mapping(public.get("detection"))
    if not speed or not detection:
        raise ValueError("comparison result needs speed and detection sections")
    return _speed_section(speed) + "\n\n" + _detection_section(detection) + "\n"


def render_private_differences(detection: dict) -> str:
    """Render the full named difference list for private attachment."""
    if not isinstance(detection, dict):
        raise ValueError("detection result must be a mapping")
    differences = _list(detection.get("differences"))
    result = str(detection.get("result") or "fail").upper()
    lines = ["# Per-case detection differences (private)", "",
             "Attach privately; do not paste into a public pull request or issue.", "",
             f"Result: **{result}** — differences: **{len(differences)}**", ""]
    if not differences:
        return "\n".join(lines + ["No differences."]) + "\n"
    lines += ["| # | Request | Set | Fields | Before | After | Intended |",
              "| ---: | --- | --- | --- | --- | --- | --- |"]
    for index, entry in enumerate(differences, start=1):
        item = _mapping(entry)
        kinds = ", ".join(str(kind) for kind in _list(item.get("kinds")))
        lines.append(f"| {index} | {_cell(item.get('name'))} | "
                     f"{_cell(_set_label(str(item.get('set') or 'unknown')))} | {_cell(kinds)} | "
                     f"{_cell(_format_side(_side_summary(item.get('before'))))} | "
                     f"{_cell(_format_side(_side_summary(item.get('after'))))} | "
                     f"{'yes' if item.get('intended') else 'no'} |")
    return "\n".join(lines) + "\n"


def _record_text(record: Any) -> str:
    """Format one snapshot record for the private full listing."""
    if not isinstance(record, dict):
        return "missing"
    rules = sorted({str(rule) for rule in record.get("matched_rules") or []})
    rules_text = ", ".join(rules) or "none"
    score = record.get("score")
    score_text = "none" if score is None else str(score)
    inspection = record.get("inspection") or "none"
    return (f"decision={record.get('decision')} rules=[{rules_text}] score={score_text} "
            f"inspection={inspection} status={record.get('status')}")


def _request_set(name: str, before: Any, after: Any) -> str:
    """Return the request set recorded on either side of one request."""
    for record in (before, after):
        if isinstance(record, dict) and record.get("set"):
            return str(record["set"])
    return name.split("/", 1)[0] if "/" in name else "unknown"


def render_case_listing(before_snapshot: dict, after_snapshot: dict, detection: dict) -> str:
    """Render every compared request with both sides for private attachment."""
    if not isinstance(before_snapshot, dict) or not isinstance(after_snapshot, dict):
        raise ValueError("snapshots must be mappings")
    before = _mapping(before_snapshot.get("requests"))
    after = _mapping(after_snapshot.get("requests"))
    changed: dict[str, list[str]] = {}
    for entry in _list(_mapping(detection).get("differences")):
        item = _mapping(entry)
        changed[str(item.get("name"))] = [str(kind) for kind in _list(item.get("kinds"))]
    names = sorted(set(before) | set(after))
    lines = ["# Per-case detection listing (private)", "",
             "Attach privately; do not paste into a public pull request or issue.", "",
             f"Requests compared: **{len(names)}** — differences: **{len(changed)}**", "",
             "| Request | Set | Before | After | Changed fields |",
             "| --- | --- | --- | --- | --- |"]
    for name in names:
        left, right = before.get(name), after.get(name)
        fields = ", ".join(changed[name]) if name in changed else "none"
        lines.append(f"| {_cell(name)} | {_cell(_set_label(_request_set(name, left, right)))} | "
                     f"{_cell(_record_text(left))} | {_cell(_record_text(right))} | "
                     f"{_cell(fields)} |")
    return "\n".join(lines) + "\n"
