---
category: Changed
title: Texts with a percentage in front of a bracket are no longer refused as SQL
---

- **Percentages with a remark in brackets pass by default.** libinjection (942100) read a number, a percent sign and a bracket as a remainder expression, so reports, slides and dashboards with lines such as `Revenue +12% (vs. Q1 2025)` were refused. The weight of the rule on an argument is no longer counted when every value is ordinary text in which each bracket stands behind a number and a percent sign and holds a remark of at least two ASCII words, numbers and sentence punctuation only.
- **SQL still blocks.** Quotes, comparisons, comments, escapes, semicolons, backslashes, variables, commas inside a remark, nested brackets, the operator signs `&`, `/`, `:`, `?` and `!`, a one-word remark such as `VAT 19% (Germany)` and any SQL word that can begin a statement, act as an operator or continue a statement as a clause, such as `select`, `sleep`, `like`, `in`, `is`, `order`, `by` or `limit`, count as before, alone and beside such a text. A remark that cannot be told apart from a SQL expression stays refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing percentages in one application only, use a separate policy there.
