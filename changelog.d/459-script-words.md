---
category: Changed
title: Texts such as "Please confirm (by phone or mail)" are no longer refused as cross-site scripting
---

- **Words that are also names of JavaScript functions pass by default in front of a remark in parentheses.** CRS 941390 reads confirm, import, alert, prompt or fetch followed by a parenthesis as a call. Its weight on an argument is now left out when every such hit would be a syntax error in a script: two words stand directly behind each other at the beginning of the parentheses, or a plain word stands directly in front of the name or behind the parentheses.
- **Calls still block**, with or without a space in front of the parenthesis, also beside such a text. The other names of the rule, such as `eval` and `setTimeout`, always count. A text that is also a valid call, such as `Import (optional)` on its own, can still be refused.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation_structured` to `off` to restore the previous behavior; this also turns off the checks for lists, tasks and Boolean searches.
