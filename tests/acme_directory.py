#!/usr/bin/env python3
"""Helpers for the runtime image check's Let's Encrypt staging directory probe.

The image check reads the live staging directory through the management API.
The staging server occasionally answers an HTTP error for a few seconds and
then recovers, so the probe repeats the call a few times over about a minute
before it fails. When the server stays away, the error says the outside server
did not answer and carries the reason Aegis returned.
"""
import time
from collections.abc import Callable

STAGING_PATH = "/api/acme/directory?url=staging"
ATTEMPTS = 4
RETRY_DELAY_SECONDS = 20


def api_failure(path: str, status: int, expected: int, body: object) -> str:
    """Describe an unexpected API answer, including the reason Aegis gave."""
    message = f"{path}: HTTP {status}, expected {expected}"
    reason = body.get("error") if isinstance(body, dict) else None
    if isinstance(reason, str) and reason:
        return f"{message}: {reason}"
    return message


def fetch_staging_terms(
    fetch: Callable[[str], dict[str, object]],
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, object]:
    """Fetch the staging directory terms, repeating a failed call until it answers.

    fetch(path) returns the parsed JSON object or raises AssertionError for a
    failed call. A failure is retried ATTEMPTS times with RETRY_DELAY_SECONDS
    between attempts, bounded by that attempt count. When every attempt fails,
    the AssertionError names the outside server and carries the last reason.
    """
    last: AssertionError | None = None
    for attempt in range(ATTEMPTS):
        try:
            return fetch(STAGING_PATH)
        except AssertionError as error:
            last = error
            if attempt + 1 < ATTEMPTS:
                sleep(RETRY_DELAY_SECONDS)
    if last is None:
        raise AssertionError("the ACME staging directory probe made no attempt")
    raise AssertionError(
        f"the outside Let's Encrypt staging directory did not answer "
        f"after {ATTEMPTS} attempts over {RETRY_DELAY_SECONDS * (ATTEMPTS - 1)} seconds: {last}"
    ) from last
