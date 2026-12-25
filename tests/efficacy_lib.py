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


corpus = json.loads(CORPUS.read_text())
corpus_ids = [entry["id"] for entry in corpus["requests"]]
# Results are correlated with the upstream log by id, so a repeated id would hide a lost request.
assert len(corpus_ids) == len(set(corpus_ids)), f"{CORPUS}: request ids must be unique"
corpus_sha = subprocess.run(["sha256sum", str(CORPUS)], text=True, capture_output=True,
                            check=True).stdout.split()[0]
aegis_commit = run("git", "-C", str(ROOT), "rev-parse", "HEAD").stdout.strip()
aegis_dirty = bool(run("git", "-C", str(ROOT), "status", "--porcelain").stdout.strip())
