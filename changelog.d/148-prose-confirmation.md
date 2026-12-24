---
category: Added
title: Prose confirmation for SQLi/XSS regex hits
---

- **Plain sentences no longer block on SQL/JavaScript keywords alone.** CRS's SQLi (942) and XSS (941) regex rules score words such as "union … select" or "JavaScript:" even in ordinary text, and one critical hit blocks at the default threshold. Managed signatures now apply the inbound threshold themselves (CRS rule 949110 runs as `pass`): a regex-only SQLi/XSS hit does not count toward the threshold for a request argument whose raw value is plain prose (words and numbers separated by spaces and `,.!?:`, at most 4 KiB, no quote, operator, bracket or markup) and in which libinjection finds neither SQLi nor XSS. The hit is still logged, the result names it in `prose_waived_rule_ids` and the access log carries the `prose_unconfirmed` signal. libinjection rules (941100, 941101, 942100), every other rule family, and values in headers, cookies or paths always count. The Base64 decode pass (`decode_inspection`) is unchanged: decoded values are scored by CRS's own threshold rule.
- **Upgrade note.** This is on by default for every policy with managed signatures, including existing ones. To restore the previous behavior for a policy, set `managed_signatures.prose_confirmation` to `off`.
