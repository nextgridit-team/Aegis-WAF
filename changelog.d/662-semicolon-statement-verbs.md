---
category: Security
title: Complete statements of more verbs behind a semicolon are refused
---

- **Statements of these verbs behind a semicolon block by default.** Detection pack rule 600152 and the shared statement check also cover SET, REVOKE, RESTORE, BEGIN, COMMIT and LOCK TABLE or LOCK TABLES. Each verb has its own completeness rule, so an ordinary sentence that uses the word keeps its request; a bare BEGIN or COMMIT behind a semicolon and a bare LOCK of a table name with no mode word stay accepted as documented limits, SET TRANSACTION and BEGIN take the transaction mode words only, SET TIME ZONE a string literal, numeric value, INTERVAL, LOCAL or DEFAULT, SET DEFAULT ROLE a mode or role list with TO, and a SET with TO accepts known or qualified parameter names only.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values and keep ordinary sentences close to the new shapes accepted with the rule's weight listed in `prose_waived_rule_ids`. Held-out replay (`tests/efficacy.py --heldout-only`) of the set `semicolon-statements`: 50/50 attacks blocked, 0/25 benign requests blocked.
- **Upgrade note.** Policies that follow the official feed receive the updated detection pack rule 600152 on the next refresh; no configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.
