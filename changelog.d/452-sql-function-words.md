---
category: Changed
title: Texts such as "The new user (Kim) cannot sign in." are no longer refused as SQL
---

- **Words that are also names of SQL functions pass by default in front of a remark in parentheses.** Words such as user, database, schema, quote, interval or timestamp followed by a parenthesis look like a function call to CRS 942140, 942151 and 942190, and to libinjection (942100) in some texts. The weight of a rule is now left out when SQL could not call the function there, because the parentheses hold plain words without a comma or operator between them, or because a plain word stands in front of the name, and when the rule finds nothing else in the value.
- **SQL function calls still block**, with or without a space in front of the parenthesis, also beside such a text. A text that is also a valid call, such as `Database (backup)` on its own, can still be refused.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. The hits stay in the rule IDs, and the rules are listed in `prose_waived_rule_ids`. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists, tasks and Boolean searches.
