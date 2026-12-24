---
category: Changed
title: Tasks and steps such as "- Create an account" are no longer refused as SQL
---

- **To-do lists, steps and notes pass by default.** CRS rule 942360 reads Create, Select, Update, Delete, Insert, Load, Rename or Drop behind a list marker, a number, a symbol or an empty line as the beginning of an SQL statement. Its weight on an argument is no longer counted when every such verb is followed by a word such as "a", "the", "your" or "new" and then by words that cannot be the rest of a statement.
- **SQL statements still block.** That includes statements that use such a word as an alias (`delete a from members a`), statements beside a task, and every text above 4 KiB. All other rules count as before. Tasks without such a word, for example `- Update dependencies`, can still be refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists and Boolean searches.
