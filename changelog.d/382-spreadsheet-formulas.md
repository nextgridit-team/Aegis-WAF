---
category: Changed
title: Spreadsheet formulas such as =IF(C2>1000,"check","ok") are no longer refused
---

- **Formulas pass by default.** CRS rules 942230 and 942151 read `IF(` with a comparison and function names such as `MID(` as SQL. Prose confirmation now reads a value that begins with `=` as a spreadsheet formula. The weight of the two rules is left out when the whole value is one formula of known functions, cells, numbers, short texts and operators.
- **SQL still blocks.** Subqueries, column names, variables, comments, escapes, unknown functions and texts with SQL words count as before, and so does everything before or behind a formula. All other rules, libinjection among them, count on formulas too.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and the rules are listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
