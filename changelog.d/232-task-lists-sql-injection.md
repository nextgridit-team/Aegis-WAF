---
category: Changed
title: Task lists, multi-line notes and Boolean searches no longer count as SQL injection
---

- **Ordinary lists and notes pass by default.** Prose confirmation read one line of plain words only, so a checklist with "select", "delete" and "from" on different lines was blocked. It now accepts several lines, each with an optional `- ` or `- [ ]` marker, when libinjection clears every line and the whole text, with and without the markers.
- **Boolean searches with an exclusion pass by default.** `(cat OR dog) AND food NOT "grain free"` was blocked by libinjection's own rule (942100). Its SQLi hits are no longer counted when a strict grammar shows that the value cannot be valid SQL. Searches that could be valid SQL, such as `(red OR blue) AND shoes`, still block.
- **Evidence.** The hits stay in the rule IDs. Lists appear in `prose_waived_rule_ids`; searches appear in `search_waived_rule_ids` and add the `search_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behaviour.
