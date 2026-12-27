---
category: Security
title: Complete statements of more verbs behind a semicolon are refused
---

- **Statements of these verbs behind a semicolon block by default.** Detection pack rule 600152 and the shared statement check also cover SET, REVOKE, RESTORE, BEGIN, COMMIT and LOCK TABLE or LOCK TABLES. Each verb has its own completeness rule, so an ordinary sentence that uses the word keeps its request; a bare BEGIN or COMMIT behind a semicolon is ordinary text and stays accepted as a documented limit, and a SET with TO accepts known or qualified parameter names only.
- **Evidence and measurement.** Engine tests refuse the recorded statements in form, JSON and query values and keep ordinary sentences close to the new shapes accepted with the rule's weight listed in `prose_waived_rule_ids`. Held-out replay (`tests/efficacy.py`): the set `semicolon-statements` blocks 31/31 attacks with 0/16 benign blocked; every held-out set present before the merge keeps its recorded result, and the sets added or extended on the default branch during the merge keep the default branch's results. The full run blocks 674/675 attack cases with 41/947 legitimate requests blocked (4.3%), unchanged from the baseline run.
- **Upgrade note.** Policies that follow the official feed receive the updated detection pack rule 600152 on the next refresh; no configuration change is needed. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.
