---
category: Security
title: GRANT statements that name a documented privilege are refused in every placement
---

- **Complete GRANT statements count in every placement.** The shared statement check reads the privilege words the supported databases document — the MySQL, PostgreSQL and SQL Server privilege lists, single-word and multi-word privileges such as `CREATE TEMPORARY TABLES`, `SHOW DATABASES`, `REPLICATION SLAVE`, `TAKE OWNERSHIP` or `VIEW DEFINITION` — so a complete GRANT statement behind a semicolon or behind a number keeps the weight of the statement rules (600151, 600152), and rule 600151's grant branch follows the same word list as the check. A comma-separated list of privileges is read as one privilege list.
- **Ordinary sentences keep their requests.** Text that is not a complete statement a database would accept still passes: a grantee or object of several ordinary words, or a word the privilege lists do not carry, keeps the sentence confirmation, in form, JSON and query values.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values behind a semicolon and behind a number, keep ordinary sentences with the same words accepted with the rule's weight listed in `prose_waived_rule_ids`, and pin the rule and the check to the same word list. Held-out replay (`tests/efficacy.py --heldout-only`) at the fix commit: the set `semicolon-statements` blocks 25/25 attacks with 0/10 benign blocked; the set `number-statements` blocks 422/422 attacks with 0/981 benign blocked.
- **Upgrade note.** Policies that follow the official feed receive the widened rule 600151 on the next refresh; no configuration change is needed.
