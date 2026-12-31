"""Inspection-heavy legitimate request bodies for benchmark 2.

Every fixture stays below the bundled baseline policy's 1 MiB request-body
limit and within the documented argument, multipart-part and decode bounds, so
the requests are inspected completely and answered 200 with response
inspection on. Bodies are built deterministically at import time; tests pin
their sizes and structure.
"""

from __future__ import annotations

import base64
import json
from typing import NamedTuple
import urllib.parse

BODY_LIMIT_BYTES = 1 << 20
NEAR_LIMIT_MIN_BYTES = 900 << 10
WORKLOAD_NAMES = (
    "json_fields", "form_fields", "multipart", "xml", "graphql", "base64",
)
_SENTENCE = "The quarterly report notes ordinary deliveries arriving on schedule with no issues. "
_WORKLOAD_META = (
    ("json_fields", "application/json"),
    ("form_fields", "application/x-www-form-urlencoded"),
    ("multipart", "multipart/form-data; boundary=aegis-benchmark-boundary"),
    ("xml", "application/xml"),
    ("graphql", "application/json"),
    ("base64", "application/json"),
)


class HeavyRequest(NamedTuple):
    """One legitimate request body shape near the inspection limit."""

    name: str
    method: str
    target: str
    content_type: str
    body: bytes


def _text(approximately: int, seed: str) -> str:
    """Return benign prose near approximately bytes, starting with seed."""
    build = seed + " "
    while len(build) < approximately:
        build += _SENTENCE
    return build[:approximately]


def _json_fields() -> bytes:
    """JSON with 800 string fields, near the 1 MiB limit and under 1000 values."""
    fields = {
        f"field_{index:04d}": _text(1180, f"Entry {index:04d} for the quarterly report")
        for index in range(800)
    }
    return json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def _form_fields() -> bytes:
    """URL-encoded form with 800 parameters, near the 1 MiB limit."""
    pairs = []
    for index in range(800):
        value = _text(1180, f"Entry {index:04d} for the quarterly report")
        pairs.append(f"field_{index:04d}=" + urllib.parse.quote_plus(value))
    return "&".join(pairs).encode("ascii")


def _multipart() -> tuple[str, bytes]:
    """Multipart form with 90 fields, near the 1 MiB limit."""
    boundary = "aegis-benchmark-boundary"
    chunks: list[str] = []
    for index in range(90):
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="part_{index:03d}"\r\n\r\n'
        )
        chunks.append(_text(10400, f"Part {index:03d} delivery note"))
        chunks.append("\r\n")
    chunks.append(f"--{boundary}--\r\n")
    return f"multipart/form-data; boundary={boundary}", "".join(chunks).encode("utf-8")


def _xml() -> bytes:
    """XML document with 400 items (800 values), near the 1 MiB limit."""
    items: list[str] = []
    for index in range(400):
        note = _text(2260, f"Item {index:04d} delivery note")
        item = f"<item><title>Item {index:04d}</title><note>{note}</note></item>"
        items.append(item)
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><items>"
            + "".join(items) + "</items>").encode("utf-8")


def _graphql() -> bytes:
    """GraphQL JSON body near 1 MiB: a small query with large variables."""
    variables = {
        f"v{index:03d}": _text(9400, f"Variable {index:03d} search text")
        for index in range(100)
    }
    fields = ", ".join(f"r{index:03d}: search(q: $v{index:03d})" for index in range(100))
    declarations = ", ".join(f"$v{index:03d}: String" for index in range(100))
    query = f"query Benchmark({declarations}) {{ {fields} }}"
    payload = {"operationName": "Benchmark", "query": query, "variables": variables}
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def _base64_fields() -> bytes:
    """JSON near 1 MiB with decoded Base64 values within the decode bounds."""
    fields: dict[str, str] = {}
    for index in range(200):
        plain = _text(900, f"Encoded {index:03d} ordinary delivery text")
        fields[f"encoded_{index:04d}"] = base64.b64encode(plain.encode("utf-8")).decode("ascii")
    for index in range(600):
        fields[f"note_{index:04d}"] = _text(1120, f"Note {index:04d} for the delivery report")
    return json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def heavy_requests() -> tuple[HeavyRequest, ...]:
    """Return the six inspection-heavy legitimate request shapes."""
    builders = {
        "json_fields": _json_fields, "form_fields": _form_fields,
        "xml": _xml, "graphql": _graphql, "base64": _base64_fields,
    }
    multipart_type, multipart_body = _multipart()
    bodies = {name: builder() for name, builder in builders.items()}
    bodies["multipart"] = multipart_body
    out = tuple(
        HeavyRequest(name, "POST", f"/benchmark/{name}",
                     multipart_type if name == "multipart" else content_type, bodies[name])
        for name, content_type in _WORKLOAD_META
    )
    for request in out:
        if not NEAR_LIMIT_MIN_BYTES <= len(request.body) < BODY_LIMIT_BYTES - 2048:
            raise ValueError(f"workload {request.name} body {len(request.body)} is not near the limit")
    return out


def contract_document() -> dict:
    """Return the OpenAPI document declaring every benchmark 2 endpoint."""
    body_schema = {"type": "object", "additionalProperties": {"type": "string"}}
    graphql_schema = {
        "type": "object",
        "properties": {
            "operationName": {"type": "string"},
            "query": {"type": "string"},
            "variables": {"type": "object", "additionalProperties": {"type": "string"}},
        },
        "additionalProperties": True,
    }
    paths: dict[str, dict] = {}
    for name, content_type in _WORKLOAD_META:
        media = content_type.split(";")[0]
        if name in ("multipart", "xml"):
            content = {media: {}}
        elif name == "graphql":
            content = {"application/json": {"schema": graphql_schema}}
        else:
            content = {media: {"schema": body_schema}}
        paths[f"/benchmark/{name}"] = {
            "post": {
                "requestBody": {"required": True, "content": content},
                "responses": {"200": {"description": "OK"}},
            }
        }
    return {
        "openapi": "3.0.3",
        "info": {"title": "Aegis traffic benchmark", "version": "1.0.0"},
        "paths": paths,
    }
