---
category: Changed
title: Footnotes, formulas and regular expressions are no longer refused as LDAP filters
---

- **Ordinary parentheses pass by default.** The detection pack's rule 600010 matched `*)`, `)(`, `(|` and `(&` anywhere, so `Fields with a star (*) are required`, `(a+b)(a-b)`, `(&euro; 12)` and the redirect rule `^/archive/(.*)$` were refused. Prose confirmation now leaves its weight out when all parentheses balance, no filter item such as `(uid=…)` is there, and each of these signs belongs to a footnote, emphasis, a formula, an HTML entity or a regular expression.
- **Injected filters still block**, also beside such a text. So does code that calls the result of an expression, such as `(name)(1)`, and a star attached to a name, such as `COUNT(*)`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies with the detection pack. The hit stays in the rule IDs, and 600010 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
