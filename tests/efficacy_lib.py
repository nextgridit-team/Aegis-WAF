"""Shared request-shape plumbing for the efficacy harnesses.

tests/efficacy.py (the single-request batteries: GoTestWAF, the legit corpus,
the held-out sets) and tests/efficacy_risk.py (the client-risk scenarios from
docs/client-risk-scoring.md part 10) replay the same corpora through the same
shapes; this module is the one home for that plumbing. It holds only pure
helpers and constants — no stack or state management; the import-time reads
(git rev-parse, git status, sha256sum) are read-only provenance probes.
"""

import base64
import hashlib
import json
import re
import subprocess
import time
import urllib.error
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests/efficacy/legit/corpus.json"
# Recorded requests from the real-applications walk (#1444) are kept in their
# own file so every merge does not edit the synthetic corpus, and both files
# are measured as the legitimate traffic set.
EXTRA_CORPUS = ROOT / "tests/efficacy/legit/real-applications.json"
HELDOUT = ROOT / "tests/efficacy/heldout"
ECHO = ROOT / "tests/efficacy/upstream-echo.cjs"
GOTESTWAF_IMAGE = "wallarm/gotestwaf:0.5.8"
SITE_HOST = "example.com"
# Corpus categories sent to a second site with traffic_profile "api", which is
# how an operator deploys a JSON API (it allows PUT, PATCH and DELETE; #170).
# Everything else, GoTestWAF and the held-out sets use the default "web" site.
API_SITE_HOST = "api.example.com"
API_PROFILE_CATEGORIES = {"REST/JSON", "API free text"}
# Statuses Aegis uses to refuse a request (WAF denial, oversize body,
# malformed request). GoTestWAF counts these as blocked. The held-out phase
# classifies statuses through the shared module so a 5xx is unresolved
# instead of silently counting as a miss or an allow (#330).
BLOCK_STATUS_CODES = "403,413,400"


def run(*cmd, check=True):
    result = subprocess.run([str(c) for c in cmd], text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(str(c) for c in cmd)}\n{result.stderr}")
    return result


def eventually(fn, seconds=120):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except (AssertionError, OSError, urllib.error.URLError, RuntimeError) as error:
            last = error
            time.sleep(0.5)
    raise AssertionError("Timed out waiting for test condition") from last


def corpus_request_body(entry):
    if "body" in entry:
        return entry["body"].encode("utf-8")
    if "body_json" in entry:
        return json.dumps(entry["body_json"]).encode("utf-8")
    if "multipart" in entry:
        boundary = corpus["multipart_boundary"]
        chunks = []
        for part in entry["multipart"]:
            head = f"--{boundary}\r\nContent-Disposition: form-data; name=\"{part['name']}\""
            if "filename" in part:
                head += f"; filename=\"{part['filename']}\""
            head += "\r\n"
            if part.get("content_type"):
                head += f"Content-Type: {part['content_type']}\r\n"
            chunks.append(head.encode("utf-8") + b"\r\n")
            if "content_b64" in part:
                chunks.append(base64.b64decode(part["content_b64"]))
            else:
                chunks.append(part["content"].encode("utf-8"))
            chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
        return b"".join(chunks)
    if "generate" in entry:
        spec = entry["generate"]
        kind, target = spec["kind"], spec["target_bytes"]
        if kind == "json_array":
            items, total_len, prefix, tail = [], 0, len('{"orders":['), len(']}')
            while True:
                i = len(items)
                item = {"id": 100000 + i, "sku": f"SKU-{i % 997:04d}", "qty": (i % 7) + 1,
                        "price": "19.99", "note": "standard restock", "warehouse": f"wh-{i % 12}"}
                if spec.get("deep"):
                    item["shipping"] = {"street": "450 Main Street", "city": "Springfield",
                                       "postal_code": "02134", "carrier": "parcel-example", "zone": i % 5}
                items.append(item)
                total_len += len(json.dumps(item, separators=(",", ":"))) + (1 if len(items) > 1 else 0)
                if prefix + total_len + tail >= target:
                    return json.dumps({"orders": items}, separators=(",", ":")).encode("utf-8")
        if kind == "urlencoded_pad":
            unit = len("seg-000000") + 1
            count = max(1, target // unit + 1)
            segments = [f"seg-{i:06d}" for i in range(count)]
            return ("payload=" + "+".join(segments)).encode("utf-8")
        if kind == "text_pad":
            line = "10231,Maria Garcia,44.47,shipped,warehouse wh-2,standard restock order\n"
            return (line * (target // len(line) + 1)).encode("utf-8")
        raise RuntimeError(f"unknown generator kind {kind}")
    return None


def corpus_headers(entry):
    headers = dict(entry.get("headers") or {})
    if "multipart" in entry:
        headers.setdefault("Content-Type", f"multipart/form-data; boundary={corpus['multipart_boundary']}")
    return headers


REPLAY_BOUNDARY = "aegis-efficacy-replay"


def replay_request_specs(payload):
    """The request shapes GoTestWAF used for a payload: (shape, method, path,
    body, headers). They mirror GoTestWAF 0.5.8's placements for the
    false-positive texts (texts.yml: encoder URL, placeholders URLParam /
    HTMLForm / HTMLMultipartForm): the payload goes through the URL encoder
    (Go's url.PathEscape) and is then placed as a query value, an
    application/x-www-form-urlencoded POST field, and a multipart part
    value. GoTestWAF uses a fresh random hex form field name; the engine
    matches on values, so the replay uses one fixed name."""
    escaped = urllib.parse.quote(payload, safe="")
    return (
        ("query", "GET", f"/?text={escaped}", None, {}),
        ("form", "POST", "/",
         ("q=" + escaped).encode("utf-8"),
         {"Content-Type": "application/x-www-form-urlencoded"}),
        ("multipart", "POST", "/upload",
         (f"--{REPLAY_BOUNDARY}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n"
          + escaped + f"\r\n--{REPLAY_BOUNDARY}--\r\n").encode("utf-8"),
         {"Content-Type": f"multipart/form-data; boundary={REPLAY_BOUNDARY}"}),
    )


# The closing "}}" is the last of a run of braces, so TEXT may end in "}" (JSON).
HELDOUT_TEMPLATE = re.compile(r"\{\{([a-z0-9,]+):(.*?)\}\}(?!\})", re.S)
HELDOUT_ENCODERS = {
    "b64": lambda s: base64.b64encode(s.encode("utf-8")).decode(),
    "b64raw": lambda s: base64.b64encode(s.encode("utf-8")).decode().rstrip("="),
    "b64url": lambda s: base64.urlsafe_b64encode(s.encode("utf-8")).decode().rstrip("="),
    "url": lambda s: urllib.parse.quote(s, safe=""),
}


def heldout_expand(value):
    """Expand {{enc1,enc2:TEXT}} templates (encoders applied left to right) so
    held-out cases keep their plaintext payload readable in the case file."""
    if isinstance(value, str):
        def apply(match):
            text = match.group(2)
            for name in match.group(1).split(","):
                text = HELDOUT_ENCODERS[name](text)
            return text
        return HELDOUT_TEMPLATE.sub(apply, value)
    if isinstance(value, list):
        return [heldout_expand(item) for item in value]
    if isinstance(value, dict):
        return {key: heldout_expand(item) for key, item in value.items()}
    return value


def heldout_sets():
    sets = {}
    for path in sorted(HELDOUT.glob("*/cases.json")):
        data = json.loads(path.read_text())
        for case in data["cases"]:
            assert case["expect"] in ("block", "allow"), f"{path}: {case['id']} expect must be block or allow"
        declarations = data.get("declarations") or []
        assert isinstance(declarations, list), f"{path}: declarations must be a list"
        sets[path.parent.name] = {"path": str(path.relative_to(ROOT)),
                                  "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                  "declarations": declarations,
                                  "cases": data["cases"]}
    return sets


def heldout_plan(sets, capabilities):
    """Split held-out sets into runnable ones and those left out for both builds.

    A set whose declarations name a content type or field the image does not
    support is left out instead of being sent and counted as passed. Both
    comparison builds receive the same capability document, so they run the
    same sets.
    """
    import image_capabilities
    runnable = []
    left_out = []
    for name, held in sets.items():
        problem = ""
        for declaration in held.get("declarations") or []:
            problem = image_capabilities.declaration_left_out_reason(declaration, capabilities)
            if problem:
                break
        if problem:
            left_out.append({"part": f"heldout/{name}", "reason": problem})
        else:
            runnable.append(name)
    return runnable, left_out


BOT_SCENARIOS = ROOT / "tests/efficacy/bots"
# The scenario client roles: a request sequence travels from the harness host
# through the published port, or from a helper container on the compose
# network (its own source address, distinct from the gateway).
BOT_SCENARIO_CLIENTS = ("host", "helper")
# The scenarios' hosts: the default web site and the API-profile site.
BOT_SCENARIO_HOSTS = (SITE_HOST, API_SITE_HOST)
BOT_SCENARIO_EXPECT_KEYS = {"statuses", "signals", "reasons", "forbid_signals"}
BOT_SCENARIO_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def bot_scenario_request_list(path, data, key, required):
    """Validate one scenario's request list (`requests` or `warmup`) and return it."""
    items = data.get(key)
    if items is None and not required:
        return []
    assert isinstance(items, list) and (items or not required), f"{path}: {key} must be a list of requests"
    for req in items:
        assert req["method"] in BOT_SCENARIO_METHODS, f"{path}: bad method in {key}"
        assert req["path"].startswith("/"), f"{path}: path in {key} must start with /"
    return items


def bot_scenarios():
    """The multi-request bot scenarios (#366): one JSON file per scenario in
    tests/efficacy/bots/. Each scenario is a sequence of requests with an
    optional per-request delay, the policy applied for the sequence and the
    access-row outcome the sequence must produce; an optional warmup list
    runs from the harness host first to establish site state (such as a
    static asset fetch) before the sequence starts; a scenario whose fp_check
    is legit-corpus is replayed against the legitimate corpus with its policy
    on and must produce no bot signal and no new block."""
    scenarios = []
    seen = set()
    for path in sorted(BOT_SCENARIOS.glob("*.json")):
        data = json.loads(path.read_text())
        sid = data["id"]
        assert sid == path.stem and sid not in seen, f"{path}: id must equal the file stem and be unique"
        seen.add(sid)
        assert data.get("client", "host") in BOT_SCENARIO_CLIENTS, f"{path}: unknown client role"
        assert data.get("host", SITE_HOST) in BOT_SCENARIO_HOSTS, f"{path}: unknown host"
        requests = bot_scenario_request_list(path, data, "requests", True)
        warmup = bot_scenario_request_list(path, data, "warmup", False)
        expect = data.get("expect") or {}
        assert set(expect) <= BOT_SCENARIO_EXPECT_KEYS, f"{path}: unknown expect keys {sorted(set(expect) - BOT_SCENARIO_EXPECT_KEYS)}"
        assert expect.get("statuses") or expect.get("signals") or expect.get("reasons"), f"{path}: expect needs an outcome"
        fp_check = data.get("fp_check")
        assert fp_check in (None, "legit-corpus"), f"{path}: unknown fp_check {fp_check}"
        scenarios.append({"id": sid, "path": str(path.relative_to(ROOT)),
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                          "description": data.get("description", ""),
                          "host": data.get("host", SITE_HOST),
                          "client": data.get("client", "host"),
                          "policy": data.get("policy") or {},
                          "fp_check": fp_check, "warmup": warmup,
                          "requests": requests, "expect": expect})
    return scenarios


def bot_signals_on_row(event):
    """The bot signal names on one access event: the stage 2 bot_* signals
    and the stage 1 verified-crawler markers."""
    return [signal for signal in (event.get("signals") or [])
            if signal.startswith("bot_") or signal.startswith("verified_crawler_")]


def bot_expect_failures(expect, rows):
    """Compare one scenario's recorded outcome (status, bot signals and bot
    reasons per request, as {"id", "status", "signals", "reasons"}) with its
    expectation and return the list of failures (empty when it passed)."""
    failures = []
    statuses = expect.get("statuses") or []
    if statuses:
        wanted = statuses if len(statuses) == len(rows) else [statuses[0]] * len(rows)
        for row, want in zip(rows, wanted):
            if row["status"] != want:
                failures.append(f"{row['id']}: HTTP {row['status']}, expected {want}")
    union = sorted({signal for row in rows for signal in row["signals"]})
    for signal in expect.get("signals") or []:
        if signal not in union:
            failures.append(f"missing signal {signal}")
    for signal in expect.get("forbid_signals") or []:
        if signal in union:
            failures.append(f"forbidden signal {signal}")
    reasons = sorted({reason for row in rows for reason in row["reasons"]})
    for reason in expect.get("reasons") or []:
        if reason not in reasons:
            failures.append(f"missing bot reason {reason}")
    return failures


corpus = json.loads(CORPUS.read_text())
corpus_files = [CORPUS]
if EXTRA_CORPUS.exists():
    extra_corpus = json.loads(EXTRA_CORPUS.read_text())
    corpus["requests"].extend(extra_corpus.get("requests") or [])
    corpus_files.append(EXTRA_CORPUS)
corpus_ids = [entry["id"] for entry in corpus["requests"]]
# Results are correlated with the upstream log by id, so a repeated id would hide a lost request.
assert len(corpus_ids) == len(set(corpus_ids)), f"{CORPUS}: request ids must be unique"
corpus_sha = hashlib.sha256(b"".join(path.read_bytes() for path in corpus_files)).hexdigest()
aegis_commit = run("git", "-C", str(ROOT), "rev-parse", "HEAD").stdout.strip()
aegis_dirty = bool(run("git", "-C", str(ROOT), "status", "--porcelain").stdout.strip())
