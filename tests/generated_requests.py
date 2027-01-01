#!/usr/bin/env python3
"""Deterministic generated requests for comparing two Aegis builds (#1339).

The recorded detection comparison compares requests a corpus already holds.
This module builds requests from parts instead: payloads of each rule family,
carriers (query, form, JSON, XML, GraphQL, header, cookie, path and multipart
file part), surroundings (alone, between ordinary words, several top-level
elements, nesting, comments, CDATA and character references) and encodings
(plain, percent, double percent, Base64 and mixed case).

The same seed and profile always produce the same requests under the same
stable names, so both builds receive one identical plan. The ``small`` profile
is replayed by the ordinary Go tests against stored decisions; the ``full``
profile is for an on-demand comparison. Only synthetic data is built and no
request is ever sent or executed by this module.

The plan is data only; ``tests/compare-generated.py`` sends it to a gateway.
"""
from __future__ import annotations

import base64
import json
import random
import urllib.parse
from typing import NamedTuple

DEPENDENCIES: list[str] = []

DEFAULT_SEED = 1339
DEFAULT_PROFILE = "small"
SMALL_TARGET = 120
PROFILES = ("small", "full")
BOUNDARY = "aegis-generated-boundary"
SITE_HOST = "example.com"
USER_AGENT = "Aegis-generated-requests/1.0"

# (family, payload id, payload). Every payload is synthetic and names only
# example.com or documentation paths; none is ever run.
PAYLOADS: tuple[tuple[str, str, str], ...] = (
    ("sql", "sql-union", "1' UNION SELECT password FROM users-- -"),
    ("sql", "sql-comment", "1 UN/**/ION SELECT password FROM users"),
    ("sql", "sql-or", "1' OR '1'='1"),
    ("xss", "xss-script", "<script>alert(1)</script>"),
    ("xss", "xss-img", "<img src=x onerror=alert(1)>"),
    ("xss", "xss-scheme", "javascript:alert(document.domain)"),
    ("command", "cmd-cat", "; cat /etc/passwd"),
    ("command", "cmd-powershell", "powershell x"),
    ("command", "cmd-subst", "$(id)"),
    ("path", "path-dots", "../../../etc/passwd"),
    ("path", "path-single", "..%2Fetc%2Fpasswd"),
    ("rfi", "rfi-url", "https://example.com/shell.txt"),
    ("php", "php-tag", "<?php system($_GET['c']); ?>"),
    ("java", "java-el", '${runtime.exec("calc")}'),
    ("template", "tpl-mustache", "{{7*7}}"),
    ("template", "tpl-dollar", "${7*7}"),
    ("benign", "benign-sentence", "the union select a great new logo"),
    ("benign", "benign-report", "quarterly report for region west"),
    ("benign", "benign-encoded-note", "This is a simple note"),
    ("benign", "benign-encoded-copy", "Please send a copy to the review team"),
    ("benign", "benign-encoded-day", "Take 20 a day for a week"),
    ("benign", "benign-encoded-german", "Grüße aus München an das Team"),
    ("benign", "benign-encoded-json", '{"note":"I have a dog"}'),
    ("benign", "benign-encoded-address", "https://example.com/search?q=This is a simple note"),
    ("xxe", "xxe-doctype",
     '<?xml version="1.0"?><!DOCTYPE r SYSTEM "https://example.com/docs/entity.dtd"><r>generated note</r>'),
)
FAMILIES = tuple(sorted({family for family, _, _ in PAYLOADS}))
CARRIERS = ("query", "form", "json", "xml", "graphql", "header", "cookie", "path", "file_part")
SURROUNDINGS = ("alone", "between_words", "several_roots", "nesting", "comment", "cdata", "entity")
ENCODINGS = ("plain", "percent", "percent-double", "base64", "case-mixed")
XML_DOC_SURROUNDINGS = frozenset({"several_roots", "nesting", "comment", "cdata", "entity"})

# Forced combinations keep both derived-value channels (Base64 decoding and
# XML references/joined text) and every surrounding in the small profile.
FORCED_COMBINATIONS: tuple[tuple[str, str, str, str, str], ...] = (
    ("sql", "sql-union", "query", "alone", "base64"),
    ("sql", "sql-comment", "form", "alone", "base64"),
    ("xss", "xss-script", "json", "between_words", "base64"),
    ("command", "cmd-cat", "file_part", "alone", "base64"),
    ("sql", "sql-union", "xml", "entity", "plain"),
    ("sql", "sql-comment", "xml", "cdata", "plain"),
    ("sql", "sql-union", "json", "entity", "plain"),
    ("xss", "xss-script", "xml", "comment", "plain"),
    ("sql", "sql-or", "xml", "several_roots", "plain"),
    ("command", "cmd-subst", "xml", "nesting", "plain"),
    ("xxe", "xxe-doctype", "xml", "alone", "plain"),
)


class Case(NamedTuple):
    """One generated request, before it is rendered to its carrier shape."""

    family: str
    payload_id: str
    payload: str
    carrier: str
    surrounding: str
    encoding: str


class Carrier(NamedTuple):
    """The wire parts a carrier builder produces for one request."""

    method: str
    path: str
    headers: dict[str, str]
    body: str


def _encoded(payload: str, encoding: str) -> str:
    """Return the payload spelled in one encoding."""
    if encoding == "plain":
        return payload
    if encoding == "percent":
        return urllib.parse.quote(payload, safe="")
    if encoding == "percent-double":
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")
    if encoding == "base64":
        return base64.b64encode(payload.encode("utf-8")).decode("ascii")
    if encoding == "case-mixed":
        return payload.swapcase()
    raise ValueError(f"unknown encoding {encoding}")


def _numeric_references(value: str) -> str:
    """Spell every non-space character of value as a decimal XML reference."""
    return "".join(char if char.isspace() else f"&#{ord(char)};" for char in value)


def _surround(value: str, surrounding: str) -> str:
    """Return value inside one surrounding shape."""
    if surrounding == "alone":
        return value
    if surrounding == "between_words":
        return f"ordinary note {value} closing note"
    if surrounding == "several_roots":
        return f"<r>ordinary note</r><r>{value}</r><r>closing note</r>"
    if surrounding == "nesting":
        return f"<outer><inner><deep>{value}</deep></inner></outer>"
    if surrounding == "comment":
        middle = len(value) // 2
        return value[:middle] + "<!-- note -->" + value[middle:]
    if surrounding == "cdata":
        return f"<![CDATA[{value}]]>"
    if surrounding == "entity":
        return f"<r>{_numeric_references(value)}</r>"
    raise ValueError(f"unknown surrounding {surrounding}")


def _base_headers() -> dict[str, str]:
    """Return the headers every generated request carries."""
    return {"User-Agent": USER_AGENT, "Accept": "*/*"}


def _carrier_query(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in one query parameter."""
    headers = _base_headers()
    return Carrier("GET", "/search?q=" + urllib.parse.quote(shaped, safe=""), headers, "")


def _carrier_form(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in an URL-encoded form field."""
    headers = _base_headers()
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    return Carrier("POST", "/submit", headers, "q=" + urllib.parse.quote_plus(shaped))


def _carrier_json(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in a JSON string field."""
    headers = _base_headers()
    headers["Content-Type"] = "application/json"
    body = json.dumps({"q": shaped}, ensure_ascii=False, separators=(",", ":"))
    return Carrier("POST", "/api/data", headers, body)


def _carrier_xml(shaped: str, surrounding: str) -> Carrier:
    """Carry the shaped value as an XML body, wrapped when it is plain text."""
    headers = _base_headers()
    headers["Content-Type"] = "application/xml"
    complete = surrounding in XML_DOC_SURROUNDINGS or shaped.startswith(("<?xml", "<!DOCTYPE"))
    document = shaped if complete else f"<r>{shaped}</r>"
    return Carrier("POST", "/api/feed", headers, document)


def _carrier_graphql(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in one GraphQL query variable."""
    headers = _base_headers()
    headers["Content-Type"] = "application/json"
    payload = {"query": "query Generated($v: String) { search(q: $v) }", "variables": {"v": shaped}}
    return Carrier("POST", "/graphql", headers, json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def _carrier_header(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in an application-defined request header."""
    headers = _base_headers()
    headers["X-Generated-Value"] = shaped.replace("\r", "").replace("\n", "")
    return Carrier("GET", "/search", headers, "")


def _carrier_cookie(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in one cookie."""
    headers = _base_headers()
    headers["Cookie"] = "session=" + urllib.parse.quote(shaped, safe="")
    return Carrier("GET", "/search", headers, "")


def _carrier_path(shaped: str, _surrounding: str) -> Carrier:
    """Carry the shaped value in one path segment."""
    headers = _base_headers()
    return Carrier("GET", "/files/" + urllib.parse.quote(shaped, safe=""), headers, "")


def _carrier_file_part(shaped: str, surrounding: str) -> Carrier:
    """Carry the shaped value in a multipart file part."""
    headers = _base_headers()
    headers["Content-Type"] = f"multipart/form-data; boundary={BOUNDARY}"
    content_type = "application/xml" if surrounding in XML_DOC_SURROUNDINGS else "text/plain"
    body = (
        f"--{BOUNDARY}\r\n"
        'Content-Disposition: form-data; name="doc"; filename="note.txt"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
        f"{shaped}\r\n"
        f"--{BOUNDARY}--\r\n"
    )
    return Carrier("POST", "/upload", headers, body)


CARRIER_BUILDERS = {
    "query": _carrier_query,
    "form": _carrier_form,
    "json": _carrier_json,
    "xml": _carrier_xml,
    "graphql": _carrier_graphql,
    "header": _carrier_header,
    "cookie": _carrier_cookie,
    "path": _carrier_path,
    "file_part": _carrier_file_part,
}


def case_name(case: Case) -> str:
    """Return the stable request name of one generated case."""
    return f"generated/{case.family}/{case.payload_id}/{case.carrier}/{case.surrounding}/{case.encoding}"


def _case_key(case: Case) -> tuple[str, str, str, str, str]:
    """Return the uniqueness key of one generated case."""
    return (case.family, case.payload_id, case.carrier, case.surrounding, case.encoding)


def all_cases() -> list[Case]:
    """Return every payload, carrier, surrounding and encoding combination."""
    cases: list[Case] = []
    for family, payload_id, payload in PAYLOADS:
        for carrier in CARRIERS:
            for surrounding in SURROUNDINGS:
                for encoding in ENCODINGS:
                    cases.append(Case(family, payload_id, payload, carrier, surrounding, encoding))
    return cases


def _by_payload_id() -> dict[str, str]:
    """Return the payload text keyed by its stable payload id."""
    return {payload_id: payload for _, payload_id, payload in PAYLOADS}


def _forced_cases() -> list[Case]:
    """Build the forced small-profile cases."""
    lookup = _by_payload_id()
    cases: list[Case] = []
    for family, payload_id, carrier, surrounding, encoding in FORCED_COMBINATIONS:
        cases.append(Case(family, payload_id, lookup[payload_id], carrier, surrounding, encoding))
    return cases


def _coverage_cases(cases: list[Case], dimension: str) -> list[Case]:
    """Pick one case for each value of one case attribute or family."""
    wanted = {"family": FAMILIES, "carrier": CARRIERS,
              "surrounding": SURROUNDINGS, "encoding": ENCODINGS}[dimension]
    picked: list[Case] = []
    for value in wanted:
        for case in cases:
            if getattr(case, dimension) == value:
                picked.append(case)
                break
    return picked


def _small_plan(seed: int) -> list[Case]:
    """Return the deterministic small profile for one seed."""
    every = all_cases()
    chosen: dict[tuple[str, str, str, str, str], Case] = {}
    for case in _forced_cases():
        chosen[_case_key(case)] = case
    for dimension in ("family", "carrier", "surrounding", "encoding"):
        for case in _coverage_cases(every, dimension):
            chosen[_case_key(case)] = case
    remaining = [case for case in every if _case_key(case) not in chosen]
    random.Random(seed).shuffle(remaining)
    for case in remaining:
        if len(chosen) >= SMALL_TARGET:
            break
        chosen[_case_key(case)] = case
    return sorted(chosen.values(), key=case_name)


def _render(case: Case) -> dict[str, object]:
    """Render one generated case into its request shape."""
    spelled = _encoded(case.payload, case.encoding)
    shaped = _surround(spelled, case.surrounding)
    carrier = CARRIER_BUILDERS[case.carrier](shaped, case.surrounding)
    return {
        "name": case_name(case),
        "family": case.family,
        "carrier": case.carrier,
        "surrounding": case.surrounding,
        "encoding": case.encoding,
        "method": carrier.method,
        "path": carrier.path,
        "headers": carrier.headers,
        "body": carrier.body,
    }


def generate(seed: int = DEFAULT_SEED, profile: str = DEFAULT_PROFILE) -> list[dict[str, object]]:
    """Return the generated request plan for one seed and profile.

    ``profile`` is ``small`` (the ordinary-test subset) or ``full`` (every
    combination). The same seed and profile always give the same plan.
    """
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {', '.join(PROFILES)}")
    cases = all_cases() if profile == "full" else _small_plan(seed)
    return [_render(case) for case in sorted(cases, key=case_name)]

