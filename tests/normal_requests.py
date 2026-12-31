"""Canonical normal-visitor request shapes for the traffic benchmarks.

The four shapes match the normal request definitions in #1240
(tiny_get, page_get, login_form and json_order) so the hostile-traffic
benchmark streams the same legitimate work as the normal speed test. Keep this
module as the single Python definition: benchmark code imports it instead of
copying request details, and the shapes stay aligned with the Go definition in
internal/loadtest/loadtest.go. The self-test reads that Go source and fails when
either definition drifts.
"""

from __future__ import annotations

from typing import NamedTuple

HOST = "benchmark.example.com"
EXPECTED_VISITOR_BODY = "benchmark visitor response"
WORKLOADS = ("tiny_get", "page_get", "login_form", "json_order")


class NormalRequest(NamedTuple):
    """One normal visitor request shape measured beside hostile traffic."""

    name: str
    method: str
    target: str
    content_type: str
    body: str
    headers: tuple[tuple[str, str], ...]


def browser_headers() -> tuple[tuple[str, str], ...]:
    """Return the headers a current desktop browser sends for a navigation."""
    return (
        ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,"
                   "image/avif,image/webp,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Accept-Encoding", "gzip, deflate, br"),
        ("Connection", "keep-alive"),
        ("Upgrade-Insecure-Requests", "1"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Site", "none"),
        ("Sec-Fetch-User", "?1"),
    )


def requests() -> tuple[NormalRequest, ...]:
    """Return the four normal request shapes the speed test measures."""
    return (
        NormalRequest(
            "tiny_get", "GET", "/healthy", "", "",
            (("User-Agent", "Aegis-benchmark"), ("Accept", "text/plain")),
        ),
        NormalRequest(
            "page_get", "GET", "/products?q=chair&page=2&sort=price", "", "",
            browser_headers(),
        ),
        NormalRequest(
            "login_form", "POST", "/login", "application/x-www-form-urlencoded",
            "username=dana%40example.com&password=correct-horse-battery&remember=on",
            browser_headers(),
        ),
        NormalRequest(
            "json_order", "POST", "/api/orders", "application/json",
            '{"order_id":"A-10482","reference":"WEB-2026-0042",'
            '"customer":{"name":"Dana Example","email":"dana@example.com"},'
            '"items":[{"sku":"CHAIR-01","qty":1,"price":129.0},'
            '{"sku":"DESK-02","qty":2,"price":249.5}],'
            '"shipping":{"city":"Amsterdam","country":"NL",'
            '"note":"deliver to loading dock"},"payment":"invoice"}',
            browser_headers(),
        ),
    )


def by_name(name: str) -> NormalRequest:
    """Return the named normal request shape or raise ValueError."""
    for shape in requests():
        if shape.name == name:
            return shape
    raise ValueError(f"unknown normal request shape {name!r}")


def headers_for(shape: NormalRequest, host: str, client_ip: str) -> dict[str, str]:
    """Build the request headers for one shape from one client address."""
    if not host or not client_ip:
        raise ValueError("host and client address are required")
    merged = {"Host": host, "X-Forwarded-For": client_ip}
    if shape.content_type:
        merged["Content-Type"] = shape.content_type
    for key, value in shape.headers:
        merged[key] = value
    merged["Connection"] = "keep-alive"
    return merged


def body_bytes(shape: NormalRequest) -> bytes | None:
    """Return the encoded request body, or None for a bodyless GET."""
    if not shape.body:
        return None
    return shape.body.encode("utf-8")
