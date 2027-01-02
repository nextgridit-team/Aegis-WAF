# Attacker view: addresses that behave alike

An attacker who switches addresses looks like many harmless visitors when every view works one address at a time.
The attacker view looks across a period and groups the addresses whose requests belong together, and it puts **what got through** first: requests the application answered, not requests Aegis refused.

The view itself only shows and never runs on the request-forwarding path. An operator can answer a whole group at once with **slow down**, **check the browser** or **block**; see [attacker-view group actions](attacker-group-actions.md).

## What it shows

Open the **Live** page and read **Addresses that belong together**. Each group lists:

- **Got through** first, then blocked, watched-only and total requests.
- The addresses in the group and how many there are.
- The applications reached.
- The first and last request time.
- What was tried: matched rule ids, path classes and methods, with counts.
- Why the members belong together and how sure that is: the shared signs, a plain confidence level (`high`, `medium` or `low`) and one sentence.

Groups are ordered by what got through, then blocks and address count.

The same answer is in the management API at `GET /api/attackers` and as the agent tool `get_attacker_view`; see [the API entry](management-api/37-attacker-view.md).
Keys and administrators limited to certain applications see only those applications.

## How addresses are grouped

The grouping reads only metadata that is already stored in the access log: the keyed connection fingerprint when an application has client TLS fingerprinting enabled (only a site-scoped HMAC is stored), the matched rule ids, the ordered path classes, request timing and the browser-string bot signals.

**A browser string is not stored in PostgreSQL** (see [evidence privacy](evidence-privacy.md)); the view never reads or stores one. Where the bot layer recorded `automation_user_agent`, `headless_user_agent` or `empty_user_agent`, that stored signal may count as one sign.

One shared sign alone never makes a group. Two addresses are linked only when they share either the connection fingerprint or the matched rule set, plus at least one independent sign from path order, timing, browser signal or the other anchor. So a shared browser signal, a common path or similar timing on its own is not enough, and 50 ordinary visitors behind one company address or using the same browser are not grouped.

Confidence reflects the shared signs: three or more shared signs, or the fingerprint beside matched rules or path order, is high; two shared signs are medium; a matched rule set with only timing or a browser signal is low.

## Limits and partial answers

Each read is bounded by time (five seconds), rows (50,000), addresses tracked in memory (5,000) and groups returned (ten).
The answer reports `complete` and `incomplete_reasons` when a limit cut it, and counts omitted groups and omitted addresses beside the list.
A read that reaches the time limit still answers with an explicit incomplete result instead of waiting.

Narrow the time window or filters (application, address, country, kind, rule or result) when the answer is incomplete.
Traffic logs keep 24 hours by default on new installations; check [log retention](logging.md) before looking further back.

## What it is not

A group is a lead from recorded metadata, not proof that every member is malicious and not a complete capture of what was attempted.
Open individual requests with [request investigation](request-investigation.md) to see recorded decisions, matched rules and any retained sample.
Aegis did not attempt to contact any address to build this view, and this view is not a replacement for a SIEM.
