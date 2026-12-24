---
category: Changed
title: Message templates with quoted placeholders are no longer refused
---

- **Templates and translations pass by default.** CRS 942550 looks for JSON and array constants in SQL and also matches a quoted placeholder, so texts such as `<a href="{{url}}">`, `Could not open "{0}".` and `File '{name}' was not found.` were refused. Prose confirmation now leaves this rule's weight out when everything it matches in an argument is a quoted placeholder.
- **Array and JSON constants still block.** PostgreSQL reads `'{name}'` as an array. The weight counts as before when the text holds an SQL operator, a condition after a number or a string, or a parenthesis around the placeholder. Lists such as `{a,b}`, square brackets, JSON objects, field names, headers and values above 64 KiB also count as before. A template whose visible text holds a character such as `=` or `|` is therefore still refused.
- **Evidence.** The hit stays in the rule IDs, is listed in `placeholder_waived_rule_ids` and adds the `placeholder_confirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
