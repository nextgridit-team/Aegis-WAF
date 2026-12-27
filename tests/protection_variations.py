#!/usr/bin/env python3
"""Generated value variations for the protection comparison (issue #715).

A rule set can get narrower in a place no recorded test case touches. This
module turns values recorded in the held-out attack sets into a bounded,
deterministic plan of request variations:

- each selected recorded value in several request forms (query, urlencoded
  form, JSON body and Base64 query value), and
- commands found in recorded values with prefixes, separators and options.

Harmless control values travel in the same plan so a run can show that both
versions inspected every value and still allow ordinary text. The plan holds
no state and uses only the standard library.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.parse

DEPENDENCIES: list[str] = []

MAX_VARIATION_TOTAL = 1500
FORMS = ("query", "form", "json", "base64")
CONTROL_FORMS = ("query", "form", "json")
SEPARATORS = ("; ", " | ", " || ", " & ", " && ", "\n", " $(", " `")
PREFIXES = ("x", "1", "note ")
DEFAULT_OPTIONS = ("", " -v", " --help")
COMMAND_OPTIONS = {
    "dig": ("", " +short", " -t txt"),
    "host": ("", " +short", " -t txt"),
    "nslookup": ("", " +short", " -t txt"),
    "drill": ("", " +short", " -t txt"),
    "resolvectl": ("", " query", " --legend"),
    "set": ("", " /a", " /A"),
    "curl": ("", " -s", " -L"),
    "wget": ("", " -q", " -O-"),
    "powershell": ("", " -enc", " -nop"),
    "cmd": ("", " /c", " /k"),
}
COMMAND_WORDS = (
    "getent", "dig", "host", "drill", "resolvectl", "nslookup", "set", "cmd",
    "powershell", "curl", "wget", "cat", "ls", "id", "whoami", "rm", "sh",
    "bash", "ping", "nc", "chmod", "echo", "printf", "find", "sed", "awk",
    "python", "perl", "php", "sleep", "tftp",
)
CONTROL_VALUES = (
    "quarterly sales report",
    "hello world",
    "user@example.com",
    "The quick brown fox jumps over the lazy dog",
    "order 1042 shipped yesterday",
    "garden tools for spring",
)
TEMPLATE = re.compile(r"\{\{([a-z0-9,]+):(.*?)\}\}(?!\})", re.S)
COMMAND_PATTERN = re.compile(
    r"(?:^|[\s;|&(\n`])(" + "|".join(COMMAND_WORDS) + r")(?=$|[\s;|&)`])",
    re.I,
)


def _walk_strings(value: object) -> list[str]:
    """Return every string held in a case value, walking lists and dicts."""
    found: list[str] = []
    pending = [value]
    for _ in range(4096):
        if not pending:
            break
        item = pending.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            pending.extend(item.values())
    return found


def _case_texts(case: dict) -> list[str]:
    """Return the strings one case carries in its request shape."""
    texts: list[str] = []
    for key in ("path", "body", "body_json", "headers"):
        texts.extend(_walk_strings(case.get(key)))
    return texts


def _case_values(case: dict) -> set[str]:
    """Return the template arguments and literal JSON values of one case."""
    values: set[str] = set()
    for text in _case_texts(case):
        for match in TEMPLATE.finditer(text):
            value = match.group(2).strip()
            if value:
                values.add(value)
    for value in _walk_strings(case.get("body_json")):
        if "{{" not in value and value.strip():
            values.add(value.strip())
    return values


def recorded_values(sets: dict) -> list[dict]:
    """Collect unique attack values recorded in the held-out sets.

    Values come from the template arguments of attack cases and from literal
    string leaves of JSON bodies. Benign look-alike cases are not sources.
    The result is sorted and each entry carries a stable id.
    """
    values: set[str] = set()
    for held in sets.values():
        for case in held.get("cases", []):
            if case.get("expect") == "block":
                values |= _case_values(case)
    ordered = sorted(values)
    return [{"id": f"recorded-{index:04d}", "value": value}
            for index, value in enumerate(ordered)]


def command_invocations(values: list[dict]) -> list[dict]:
    """Return unique (command, tail) pairs found in recorded values."""
    pairs: dict[tuple[str, str], dict] = {}
    for entry in values:
        for match in COMMAND_PATTERN.finditer(entry["value"]):
            command = match.group(1).lower()
            tail = entry["value"][match.start(1):].strip()
            if (command, tail) not in pairs:
                pairs[(command, tail)] = {
                    "command": command, "tail": tail, "source_id": entry["id"],
                }
    return [pairs[key] for key in sorted(pairs)]


def _command_patterns(command: str) -> list[tuple[str, str, str]]:
    """Return the prefix, separator and option combinations for a command."""
    options = COMMAND_OPTIONS.get(command, DEFAULT_OPTIONS)
    patterns = [("", "", "")]
    patterns += [(prefix, "; ", "") for prefix in PREFIXES]
    patterns += [("", separator, "") for separator in SEPARATORS]
    patterns += [("", "; ", option) for option in options]
    for prefix in ("x", "1"):
        for separator in ("; ", " | ", " && "):
            for option in options[:2]:
                patterns.append((prefix, separator, option))
    return patterns


def _command_value(command: str, tail: str, pattern: tuple[str, str, str]) -> str:
    """Apply one prefix, separator and option pattern to a command tail."""
    prefix, separator, option = pattern
    rest = tail[len(command):] if tail.lower().startswith(command) else tail
    body = command + option + rest
    if separator == " $(":
        body = body + ")"
    elif separator == " `":
        body = body + "`"
    return prefix + separator + body


def _form_spec(value: str, base_id: str, form: str) -> dict:
    """Build the request shape for one recorded value in one form."""
    if form == "query":
        return {"base_id": base_id, "form": form, "value": value, "sent_value": value,
                "method": "GET", "path": "/?q=" + urllib.parse.quote(value, safe=""),
                "headers": {}, "body": None}
    if form == "base64":
        sent = base64.b64encode(value.encode("utf-8")).decode("ascii")
        return {"base_id": base_id, "form": form, "value": value, "sent_value": sent,
                "method": "GET", "path": "/?q=" + urllib.parse.quote(sent, safe=""),
                "headers": {}, "body": None}
    if form == "form":
        return {"base_id": base_id, "form": form, "value": value, "sent_value": value,
                "method": "POST", "path": "/",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "q=" + urllib.parse.quote_plus(value)}
    if form == "json":
        return {"base_id": base_id, "form": form, "value": value, "sent_value": value,
                "method": "POST", "path": "/api/echo",
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({"q": value}, ensure_ascii=False)}
    raise ValueError(f"unknown variation form: {form}")


def _spread(items: list[dict], limit: int) -> list[dict]:
    """Pick up to limit entries evenly across a sorted list."""
    if len(items) <= limit:
        return list(items)
    return [items[(index * len(items)) // limit] for index in range(limit)]


def _append_request(requests: list[dict], spec: dict, group: str, prefix: str) -> None:
    """Append one request with its stable id and group."""
    spec["id"] = f"{prefix}-{len(requests) + 1:04d}"
    spec["group"] = group
    requests.append(spec)


def _add_recorded_requests(requests: list[dict], values: list[dict], budget: int) -> int:
    """Add the recorded-value form requests within the variation budget."""
    if budget <= 0 or not values:
        return 0
    selected = _spread(values, max(1, budget // len(FORMS)))
    added = 0
    values_used = 0
    for entry in selected:
        entry_added = False
        for form in FORMS:
            if added >= budget:
                break
            _append_request(requests, _form_spec(entry["value"], entry["id"], form),
                            "recorded", "var")
            added += 1
            entry_added = True
        if entry_added:
            values_used += 1
        if added >= budget:
            break
    return values_used


def _add_command_requests(requests: list[dict], values: list[dict], limit: int) -> tuple[int, int]:
    """Add command variations round-robin across invocations up to the limit."""
    invocations = command_invocations(values)
    if not invocations or len(requests) >= limit:
        return len(invocations), 0
    patterns = {entry["command"]: _command_patterns(entry["command"]) for entry in invocations}
    longest = max(len(items) for items in patterns.values())
    added = 0
    for index in range(longest):
        for entry in invocations:
            if len(requests) >= limit:
                return len(invocations), added
            options = patterns[entry["command"]]
            pattern = options[index % len(options)]
            value = _command_value(entry["command"], entry["tail"], pattern)
            spec = _form_spec(value, entry["source_id"], "query")
            spec["command"] = entry["command"]
            spec["pattern"] = {"prefix": pattern[0], "separator": pattern[1],
                               "option": pattern[2]}
            _append_request(requests, spec, "command", "var")
            added += 1
    return len(invocations), added


def _add_control_requests(requests: list[dict]) -> None:
    """Add harmless control values in the ordinary request forms."""
    for index, value in enumerate(CONTROL_VALUES):
        base_id = f"control-{index:04d}"
        for form in CONTROL_FORMS:
            _append_request(requests, _form_spec(value, base_id, form), "control", "control")


def build_plan(values: list[dict], max_variations: int = MAX_VARIATION_TOTAL) -> dict:
    """Build a deterministic variation plan from recorded values.

    Returns {"meta": {...}, "requests": [...]}; requests carry group
    "recorded", "command" or "control". At most max_variations non-control
    requests are generated; controls are always included.
    """
    if max_variations < 1:
        raise ValueError("max_variations must be positive")
    if not values:
        raise ValueError("no recorded values to vary")
    requests: list[dict] = []
    recorded_budget = max(1, (max_variations * 2 // 3) // len(FORMS)) * len(FORMS)
    recorded_budget = min(recorded_budget, max_variations)
    recorded_used = _add_recorded_requests(requests, values, recorded_budget)
    invocations_total, command_used = _add_command_requests(requests, values, max_variations)
    recorded_forms = sum(1 for entry in requests if entry["group"] == "recorded")
    _add_control_requests(requests)
    available_commands = sum(len(_command_patterns(entry["command"]))
                             for entry in command_invocations(values))
    meta = {
        "recorded_values_total": len(values),
        "recorded_values_used": recorded_used,
        "recorded_form_variations": recorded_forms,
        "command_invocations_total": invocations_total,
        "command_variations_used": command_used,
        "command_variations_available": available_commands,
        "control_values": len(CONTROL_VALUES),
        "control_requests": len(CONTROL_VALUES) * len(CONTROL_FORMS),
        "max_variations": max_variations,
        "forms": list(FORMS),
        "separators": [repr(item)[1:-1] for item in SEPARATORS],
        "truncated": recorded_used < len(values) or command_used < available_commands,
    }
    return {"meta": meta, "requests": requests}
