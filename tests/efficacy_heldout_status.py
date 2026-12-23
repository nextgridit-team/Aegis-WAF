"""Held-out status classification for the efficacy harness (issue #330).

The held-out phase used to count a request as blocked only when it answered
400, 403 or 413 and treated every other status as an ordinary allow, so a 5xx
under host load reported every attack as missed and every benign case as
allowed while the run still passed. This module names the third verdict: a
response that is neither a block status nor a 2xx/3xx allow is unresolved, and
an unresolved case fails the phase instead of hiding in the miss counts.

Imported by tests/efficacy.py and by its self-test; no Docker, no network.
"""

# Statuses Aegis uses to refuse a request (WAF denial, oversize body,
# malformed request). GoTestWAF counts these as blocked.
BLOCK_STATUSES = frozenset({400, 403, 413})


def heldout_status_class(status_code):
    """Classify one held-out response status.

    Returns "blocked" for the refusal statuses, "allowed" for a 2xx/3xx, and
    "unresolved" for anything else (server errors, auth failures, stray 4xx)
    plus a missing status: a case the stack never answered properly is not
    evidence about detection either way.
    """
    if status_code in BLOCK_STATUSES:
        return "blocked"
    if isinstance(status_code, int) and 200 <= status_code < 400:
        return "allowed"
    return "unresolved"


def summarize_heldout_rows(rows):
    """Summarize one set's held-out rows: block/allow counts and unresolved.

    The block and allow counts are exactly the ones the phase reported before
    (a 5xx was already counted as not blocked); the difference is that the
    unresolved cases are named and counted so the phase can fail on them.
    """
    summary = {"attack_total": 0, "attack_blocked": 0,
               "benign_total": 0, "benign_blocked": 0,
               "unresolved": 0, "unresolved_ids": []}
    for index, row in enumerate(rows):
        kind = heldout_status_class(row["status"])
        if row["expect"] == "block":
            summary["attack_total"] += 1
            if kind == "blocked":
                summary["attack_blocked"] += 1
        else:
            summary["benign_total"] += 1
            if kind == "blocked":
                summary["benign_blocked"] += 1
        if kind == "unresolved":
            summary["unresolved"] += 1
            summary["unresolved_ids"].append(row.get("id", f"row-{index}"))
    return summary
