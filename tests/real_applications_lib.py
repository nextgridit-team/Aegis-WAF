"""Shared helpers for the real-applications false-alarm harness.

`tests/real_applications.py` starts one well-known self-hosted application at a
time in throwaway containers, first without Aegis (the control run) and then
behind Aegis with the default policy, drives everyday tasks in a real browser,
and reports every request Aegis refuses or would refuse in watch mode.  This
module holds the plumbing shared by every application module: compose stacks,
generated made-up uploads, request sanitising, access-log reading and cause
grouping.  It stores no per-application knowledge; each application lives in
its own file under `tests/real_applications/`.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import wave
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
APPS_DIR = ROOT / "tests" / "real_applications"
BROWSER_SCRIPT = ROOT / "tests" / "real_applications_browser.cjs"
AEGIS_IMAGE_DEFAULT = "aegis-waf:real-applications"
BLOCK_STATUS_CODES = {400, 403, 413}
SECRET_KEY = re.compile(
    r"(?i)(pass(word)?|pwd|secret|token|csrf|nonce|session|auth|api[_-]?key|cookie|otp|verification|_wpnonce|security)")
SENSITIVE_HEADER = re.compile(
    r"(?i)(cookie|authorization|token|nonce|csrf|session|api[_-]?key|secret)")
SAFE_HEADERS = {"accept", "accept-language", "content-type", "x-requested-with", "user-agent", "origin", "referer"}
MAX_BODY_BYTES = 262_144


@dataclass(frozen=True)
class AppSettings:
    """Per-run values an application module uses to configure itself."""

    base_url: str
    host: str
    port: int
    phase: str
    uploads: Path
    state: dict[str, str] = field(default_factory=dict)

    def value(self, key: str) -> str:
        """Return one generated per-run setting, raising when it was never set."""
        if key not in self.state:
            raise KeyError(f"missing application setting {key}")
        return self.state[key]


def try_run(*command: str | Path, env: dict[str, str] | None = None, timeout: int = 600,
            cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run one command and return its completed process whatever its exit status."""
    result = subprocess.run([str(part) for part in command], text=True, capture_output=True,
                            env=env, timeout=timeout, cwd=cwd)
    if result.returncode < 0:
        raise RuntimeError(f"Command killed by signal {-result.returncode}: {' '.join(str(p) for p in command)}")
    return result


def run(*command: str | Path, env: dict[str, str] | None = None, timeout: int = 600,
        cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run one command and return its completed process, raising on failure."""
    result = try_run(*command, env=env, timeout=timeout, cwd=cwd)
    if result.returncode:
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(str(p) for p in command)}\n"
            f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
    return result


def try_docker(*arguments: str, env: dict[str, str] | None = None,
               timeout: int = 300) -> subprocess.CompletedProcess[str]:
    """Run one docker command and return its result whatever its exit status."""
    return try_run("docker", *arguments, env=env, timeout=timeout)


def docker(*arguments: str, env: dict[str, str] | None = None,
           timeout: int = 300) -> subprocess.CompletedProcess[str]:
    """Run one docker command with the given environment, raising on failure."""
    return run("docker", *arguments, env=env, timeout=timeout)


def free_port() -> int:
    """Return one free loopback TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _ready_opener(tls_context: ssl.SSLContext | None) -> urllib.request.OpenerDirector:
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        """Return a redirect response directly instead of following it."""

        def redirect_request(self, *args: object, **kwargs: object) -> None:
            """Refuse to follow redirects."""
            return None

    handlers: list[urllib.request.BaseHandler] = [NoRedirect()]
    if tls_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=tls_context))
    return urllib.request.build_opener(*handlers)


def wait_http(url: str, timeout: float = 180.0,
              statuses: tuple[int, ...] = (200, 201, 204, 300, 301, 302, 303, 401, 403),
              headers: dict[str, str] | None = None,
              tls_context: ssl.SSLContext | None = None) -> int:
    """Wait until url answers one of the accepted statuses; return that status."""
    opener = _ready_opener(tls_context)
    deadline = time.monotonic() + timeout
    last = "no response"
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request(url, headers=headers or {})
            with opener.open(request, timeout=5) as response:
                if response.status in statuses:
                    return int(response.status)
                last = f"HTTP {response.status}"
        except urllib.error.HTTPError as error:
            if error.code in statuses:
                return int(error.code)
            last = f"HTTP {error.code}"
        except (OSError, urllib.error.URLError) as error:
            last = str(error)
        time.sleep(1.0)
    raise AssertionError(f"timed out waiting for {url}: {last}")


def unverified_tls_context() -> ssl.SSLContext:
    """Return a client TLS context for loopback readiness checks with a TLS 1.2 floor."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def wait_tls(host: str, port: int, timeout: float = 60.0) -> None:
    """Wait until a TLS listener answers a handshake for host on loopback port."""
    context = unverified_tls_context()
    deadline = time.monotonic() + timeout
    last = "no handshake"
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    return
        except OSError as error:
            last = str(error)
        time.sleep(1.0)
    raise AssertionError(f"TLS listener for {host} on 127.0.0.1:{port} did not answer: {last}")


def write_png(path: Path, width: int = 96, height: int = 64) -> None:
    """Write a small valid PNG made-up picture."""

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)

    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            row.extend((x * 255 // width, y * 255 // height, 160))
        rows.append(bytes(row))
    raw = zlib.compress(b"".join(rows), 6)
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", raw) + chunk(b"IEND", b""))


def write_pdf(path: Path) -> None:
    """Write a minimal single-page PDF holding made-up text."""
    stream = b"BT /F1 18 Tf 72 720 Td (Example invoice 2027-01) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    data.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    path.write_bytes(bytes(data))


def write_audio(path: Path) -> None:
    """Write a short made-up WAV tone."""
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(8000)
        frames = bytearray()
        for i in range(4000):
            frames.extend(struct.pack("<h", int(6000 * ((i % 40) / 40 - 0.5))))
        handle.writeframes(bytes(frames))


def write_video(path: Path) -> bool:
    """Write a tiny made-up MP4 with ffmpeg; return False when ffmpeg is missing."""
    if not shutil.which("ffmpeg"):
        return False
    result = try_run("ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i",
                     "testsrc=size=160x120:rate=10:duration=1", "-pix_fmt", "yuv420p", str(path), timeout=120)
    return result.returncode == 0 and path.exists()


def generate_uploads(directory: Path) -> dict[str, str]:
    """Create the made-up files every application scenario may upload."""
    directory.mkdir(parents=True, exist_ok=True)
    write_png(directory / "photo.png")
    write_pdf(directory / "document.pdf")
    write_audio(directory / "tone.wav")
    write_video(directory / "clip.mp4")
    (directory / "notes.md").write_text(
        "# Example project notes\n\n"
        "This page records the ordinary work of an example team.\n\n"
        "| Item | Owner | Status |\n| --- | --- | --- |\n"
        "| First draft | Maria Garcia | Open |\n| Second review | Tomas Novak | Done |\n\n"
        "```python\n"
        "def total(prices):\n"
        "    return sum(prices)\n"
        "```\n\n"
        "The chart is stored beside these notes as photo.png.\n", encoding="utf-8")
    (directory / "report.csv").write_text(
        "date,region,orders,revenue\n"
        "2027-01-02,North,14,1240.50\n"
        "2027-01-03,South,9,860.00\n"
        "2027-01-04,West,18,1710.25\n", encoding="utf-8")
    (directory / "sample.txt").write_text(
        "Example support note: the printer on floor two needs paper every Monday.\n", encoding="utf-8")
    return {"png": "photo.png", "pdf": "document.pdf", "audio": "tone.wav", "video": "clip.mp4",
            "markdown": "notes.md", "csv": "report.csv", "text": "sample.txt"}


def new_state() -> dict[str, str]:
    """Return fresh made-up credentials and content labels for one run."""
    return {
        "admin_user": "example-admin",
        "admin_email": "admin@example.com",
        "admin_password": secrets.token_urlsafe(18),
        "user_password": secrets.token_urlsafe(18),
        "db_password": secrets.token_urlsafe(18),
        "secret_key": secrets.token_urlsafe(32),
        "site_title": "Example Workspace",
        "post_title": f"Example notes {secrets.token_hex(3)}",
        "post_body": "Ordinary project update with a small table and a code sample.",
        "comment": "Looks good, thank you for the update.",
    }


def generate_certificate(host: str, directory: Path) -> tuple[Path, Path]:
    """Create a self-signed certificate for host; return the chain and key paths."""
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / "cert.pem", directory / "key.pem"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
        "-days", "3", "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host},IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:FALSE", timeout=60)
    return cert, key


def target_header_names(targets: dict[str, list[str]]) -> set[str]:
    """Return the header names a rule reported, including TX evidence names."""
    names: set[str] = set()
    for items in targets.values():
        for item in items:
            text = str(item)
            if text.startswith("REQUEST_HEADERS:"):
                names.add(text.split(":", 1)[1])
            elif text.startswith("REQUEST_HEADERS_NAMES:"):
                names.add(text.split(":", 1)[1])
            elif text.startswith("TX:header_name_"):
                names.add(text.split("_", 3)[-1])
    return names


def safe_headers(headers: dict[str, str], row_targets: dict[str, list[str]] | None = None) -> dict[str, str]:
    """Return the request headers safe to store, without credentials."""
    wanted = {name.lower() for name in SAFE_HEADERS} | {name.lower() for name in target_header_names(row_targets or {})}
    kept: dict[str, str] = {}
    for name, value in headers.items():
        if name.lower() in wanted and not SENSITIVE_HEADER.search(name):
            kept[name] = value
    return kept


def _sanitize_json(value: Any) -> Any:
    """Replace credential-looking JSON members with a fixed made-up value (iterative)."""
    root: Any = None
    stack: list[tuple[Any, Any, Any]] = [(value, None, None)]
    while stack:
        current, parent, key = stack.pop()
        if isinstance(current, dict):
            cleaned: Any = {}
            for name, item in current.items():
                if isinstance(item, str) and SECRET_KEY.search(str(name)):
                    cleaned[name] = "example-value"
                else:
                    stack.append((item, cleaned, name))
            result = cleaned
        elif isinstance(current, list):
            result = [None] * len(current)
            for index, item in enumerate(current):
                stack.append((item, result, index))
        else:
            result = current
        if parent is None:
            root = result
        else:
            parent[key] = result
    return root


def _sanitize_form(text: str) -> str:
    """Replace credential-looking form fields while keeping every other byte."""
    pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
    out = []
    for key, value in pairs:
        out.append((key, "example-value" if SECRET_KEY.search(key) else value))
    return urllib.parse.urlencode(out)


def _parse_part(raw: bytes) -> dict[str, str] | None:
    """Turn one multipart part into a corpus part, or None when it has no name."""
    head, _, content = raw.partition(b"\r\n\r\n")
    content = content[:-2] if content.endswith(b"\r\n") else content
    name_match = re.search(rb'name="([^"]*)"', head)
    if not name_match:
        return None
    part: dict[str, str] = {"name": name_match.group(1).decode("utf-8", "replace")}
    file_match = re.search(rb'filename="([^"]*)"', head)
    if file_match:
        part["filename"] = file_match.group(1).decode("utf-8", "replace")
    type_match = re.search(rb"Content-Type:\s*([^\r\n]+)", head, re.IGNORECASE)
    if type_match:
        part["content_type"] = type_match.group(1).decode("utf-8", "replace").strip()
    if SECRET_KEY.search(part["name"]):
        part["content"] = "example-value"
    else:
        try:
            part["content"] = content.decode("utf-8")
        except UnicodeDecodeError:
            part["content_b64"] = base64.b64encode(content).decode("ascii")
    return part


def _parse_multipart(content_type: str, body: bytes) -> list[dict[str, str]] | None:
    """Split a multipart body into corpus parts, or return None when not multipart."""
    match = re.search(r"boundary=\"?([^;\s\"]+)", content_type)
    if not match:
        return None
    boundary = ("--" + match.group(1)).encode()
    parts: list[dict[str, str]] = []
    for raw in body.split(boundary)[1:]:
        if raw.startswith(b"--"):
            break
        part = _parse_part(raw.lstrip(b"\r\n"))
        if part is not None:
            parts.append(part)
    return parts or None


def _body_as_json(content_type: str, body: bytes) -> dict[str, Any] | None:
    """Return the sanitised JSON body, or None when the content is not JSON."""
    if "json" not in content_type.lower():
        return None
    try:
        return {"body_json": _sanitize_json(json.loads(body))}
    except ValueError:
        return None


def _body_as_form(content_type: str, body: bytes) -> dict[str, Any] | None:
    """Return the sanitised URL-encoded form body, or None for another content type."""
    if "application/x-www-form-urlencoded" not in content_type.lower():
        return None
    return {"body": _sanitize_form(body.decode("utf-8", "replace"))}


def _body_as_multipart(content_type: str, body: bytes) -> dict[str, Any] | None:
    """Return the sanitised multipart body, or None when the content is not multipart."""
    if not content_type.lower().startswith("multipart/form-data"):
        return None
    parts = _parse_multipart(content_type, body)
    return {"multipart": parts} if parts else None


def sanitize_body(content_type: str, body: bytes) -> dict[str, Any]:
    """Return a corpus-shaped, secret-free body for one recorded request."""
    if not body:
        return {}
    lower = content_type.lower()
    for helper in (_body_as_json, _body_as_form, _body_as_multipart):
        cleaned = helper(content_type, body)
        if cleaned is not None:
            return cleaned
    if any(kind in lower for kind in ("text/", "xml", "graphql", "javascript")):
        return {"body": body.decode("utf-8", "replace")[:MAX_BODY_BYTES]}
    return {"body": base64.b64encode(body[:MAX_BODY_BYTES]).decode("ascii")}


def clean_path(url: str, host: str | None = None) -> str:
    """Return the request target relative to the origin, client id and query kept."""
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return path


def load_row_managed(row: dict[str, Any]) -> dict[str, Any]:
    """Return the row's managed_signatures object whether stored as JSON or text."""
    managed = row.get("managed_signatures")
    if isinstance(managed, str) and managed:
        try:
            managed = json.loads(managed)
        except ValueError:
            managed = {}
    return managed if isinstance(managed, dict) else {}


def row_rules(row: dict[str, Any]) -> list[int]:
    """Return every matched managed rule id of an access-log row, scoring helpers included."""
    managed = load_row_managed(row)
    values = managed.get("rule_ids") or row.get("rule_ids") or []
    return sorted({int(value) for value in values if str(value).isdigit()})


def scoring_rule(rule_id: int) -> bool:
    """Return whether a rule id is an anomaly-threshold helper rather than a detector."""
    return 949000 <= rule_id < 950000


def row_targets(row: dict[str, Any]) -> dict[str, list[str]]:
    """Return the matched collection and key per detection rule id."""
    managed = load_row_managed(row)
    targets = managed.get("targets")
    return targets if isinstance(targets, dict) else {}


def _rule_parts(items: list[str]) -> list[str]:
    """Pick the evidence strings of one rule, preferring its matched value over its name."""
    evidence = [str(item) for item in items if str(item).startswith("TX:")]
    if evidence:
        return evidence
    arguments = [str(item) for item in items if str(item).startswith(("ARGS", "XML", "JSON", "REQUEST_COOKIES"))]
    return arguments or [str(item) for item in items]


def matched_parts(row: dict[str, Any]) -> list[str]:
    """Return the request parts each detector rule reported, without scoring-helper noise."""
    targets = row_targets(row)
    detectors = {rule: items for rule, items in targets.items()
                 if rule.isdigit() and not scoring_rule(int(rule))}
    chosen: set[str] = set()
    for items in (detectors or targets).values():
        chosen.update(_rule_parts(items))
    return sorted(chosen)


def would_refuse(row: dict[str, Any]) -> bool:
    """Return whether Aegis blocked, or in watch mode would block, this row."""
    if row.get("blocked"):
        return True
    managed = load_row_managed(row)
    return bool(managed.get("rule_ids") or row.get("rule_ids"))


def cause_key(row: dict[str, Any]) -> tuple[str, ...]:
    """Group false alarms by their detector rules and the request parts they matched."""
    rules = [str(rule) for rule in row_rules(row) if not scoring_rule(rule)]
    return tuple(sorted(rules)) + tuple(matched_parts(row))


def false_alarm_entry(app_title: str, response: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    """Build one false-alarm record: application, action, rule and request part."""
    content_type = ""
    for name, value in (response.get("headers") or {}).items():
        if name.lower() == "content-type":
            content_type = value
    headers = safe_headers(response.get("headers") or {}, row_targets(row))
    body = b""
    if response.get("post_data_b64"):
        body = base64.b64decode(response["post_data_b64"])
    elif response.get("post_data"):
        body = str(response["post_data"]).encode("utf-8", "replace")
    targets = row_targets(row)
    parts = matched_parts(row)
    return {
        "application": app_title,
        "action": response.get("action", ""),
        "method": response.get("method", row.get("method", "")),
        "path": clean_path(response.get("url", "")),
        "status": response.get("status"),
        "blocked": bool(row.get("blocked")),
        "observed": (not bool(row.get("blocked"))) and bool(row_rules(row)),
        "rules": row_rules(row),
        "targets": targets,
        "parts": parts,
        "cause": list(cause_key(row)),
        "request": {"method": response.get("method", ""), "path": clean_path(response.get("url", "")),
                    "headers": headers, "content_type": content_type, **sanitize_body(content_type, body)},
    }


def _corpus_note(alarm: dict[str, Any]) -> str:
    """Describe the detector rules and matched parts for one saved corpus entry."""
    rules = [rule for rule in alarm["rules"] if not scoring_rule(int(rule))] or alarm["rules"]
    return (f"{alarm['action']}: matched rule(s) {', '.join(str(r) for r in rules)}"
            f" on {', '.join(alarm['parts']) or 'the request'}.")


def _ordinary_headers(request: dict[str, Any]) -> dict[str, str]:
    """Return the ordinary request headers worth keeping for the saved test set."""
    return {name: value for name, value in (request.get("headers") or {}).items()
            if name.lower() in ("accept", "content-type") or name.lower().startswith("x-")}


def _corpus_headers(request: dict[str, Any]) -> dict[str, str]:
    """Keep only ordinary request headers, without a recorded multipart boundary."""
    headers = _ordinary_headers(request)
    if "multipart" in request:
        return {name: value for name, value in headers.items() if name.lower() != "content-type"}
    has_type = any(name.lower() == "content-type" for name in headers)
    if request.get("content_type") and not has_type:
        headers["Content-Type"] = request["content_type"]
    return headers


def corpus_entry(app_slug: str, index: int, app_title: str, alarm: dict[str, Any]) -> dict[str, Any]:
    """Build one legitimate-corpus entry (without secrets) from a false alarm."""
    request = alarm["request"]
    entry: dict[str, Any] = {
        "id": f"real-{app_slug}-{index:03d}",
        "category": f"Real applications: {app_title}",
        "method": request["method"],
        "path": request["path"],
        "headers": _corpus_headers(request),
        "note": _corpus_note(alarm),
    }
    for key in ("body", "body_json", "multipart"):
        if key in request:
            entry[key] = request[key]
            break
    return entry


def group_alarms(alarms: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group false alarms by cause, largest first, with the applications and actions hit."""
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for alarm in alarms:
        key = tuple(alarm["cause"])
        group = groups.setdefault(key, {"cause": list(key), "rules": alarm["rules"], "parts": alarm["parts"],
                                        "applications": [], "actions": [], "count": 0})
        group["count"] += 1
        if alarm["application"] not in group["applications"]:
            group["applications"].append(alarm["application"])
        for action in (f"{alarm['application']}: {alarm['action']}",):
            if action not in group["actions"]:
                group["actions"].append(action)
    return sorted(groups.values(), key=lambda item: (-item["count"], item["cause"]))


def compact_alarm(alarm: dict[str, Any]) -> dict[str, Any]:
    """Return the report form of a false alarm, without duplicated request bodies."""
    return {key: alarm[key] for key in ("application", "action", "method", "path", "status", "blocked",
                                        "observed", "rules", "targets", "parts", "cause")}


def make_upload_dir(base: Path) -> Path:
    """Create a fresh uploads directory with made-up files for one phase."""
    uploads = base / "uploads"
    generate_uploads(uploads)
    return uploads
