---
category: Changed
title: Regular expressions with counts such as {6,20} are no longer refused
---

- **Validation rules, redirect rules and JSON Schema pass by default.** CRS 932280 looks for shell brace expansion such as `{cat,file}` and matched the count in patterns such as `^[a-z0-9_-]{3,16}$`. Prose confirmation now leaves its weight out when every match in the argument is a count of numbers behind an element of a regular expression.
- **Commands still block.** Braces with words, options, paths or empty pieces count as before, also beside or around such a count, and so do numbers in braces attached to a program, address or file name.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
