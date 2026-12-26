---
category: Security
title: Complete SQL statements behind a semicolon are refused
---

- **Statements behind a semicolon block by default.** Detection pack rule 600152 reads a statement verb behind a semicolon, and the shared statement check of #524 decides whether the text behind the semicolon is a complete statement that a database would accept, with nothing behind it but a further clause of that statement, a semicolon, a comment or the end of the value. A verb with an object word alone is not complete, so ordinary sentences with a semicolon keep their requests; where the check cannot tell ordinary text from a statement, and for text the check cannot read as it was sent, the weight counts.
- **Names in other scripts are read as names.** The statement reader treats bytes from 0x80 on as part of a word, as the supported databases do inside identifiers, so a table, column or grantee name with such bytes counts as a name.
- **Declared SQL fields keep their requests.** The `sql` field-declaration content type leaves out the weight of the pack's SQL statement rules (600140, 600150, 600151, 600152) with the 942 family, so an operator-declared SQL field still accepts multi-statement schema and migration text.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values and keep ordinary sentences with a semicolon accepted with the rule's weight listed in `prose_waived_rule_ids`. Held-out replay (`tests/efficacy.py --heldout-only`): the set `semicolon-statements` blocks 18/18 attacks with 0/7 benign blocked; every other held-out set keeps its exact result, and the whole held-out corpus blocks 2180/2181 attacks with 83/1749 benign blocked.
- **Upgrade note.** Policies that follow the official feed receive detection pack rule 600152 on the next refresh; no configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.
