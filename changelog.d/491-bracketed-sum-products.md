---
category: Fixed
title: Products of bracketed sums no longer count as LDAP filters
---
- **Exercise sheets and formulas pass by default.** The detection pack's rule 600010 matched `)(` in texts such as `(x+3)(x-3)` or `(x 2 + 1)(x - 1)`, and a lettered or numbered list marker at the start of a line such as `a)` or `2)` left parentheses unbalanced. Prose confirmation now treats a product of bracketed sums, a variable power typed after a space, and such a list marker as ordinary text; the hit stays in the evidence.
- **LDAP filters stay counted.** When rule 600010 matches, an assertion such as `(uid=kim)`, a filter with an operator or wildcard such as `(&(objectClass=person)(uid=*))` or `(|(cn=a)(cn=b))`, and `(mail=kim@example.com)` are never treated as ordinary text, also beside such a product.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies with the detection pack. The hit stays in the rule IDs, and 600010 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
