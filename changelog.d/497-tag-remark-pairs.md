---
category: Changed
title: Remarks in parentheses inside an HTML tag pair no longer count as shell expressions
---
- **HTML remarks inside a matching tag pair pass by default.** A remark in parentheses directly inside a matching tag pair, such as `<i>(door slams)</i>`, `<p>(gluten free)</p>` or `<p>Opening hours <strong>(closed Mondays)</strong> on the door.</p>`, no longer counts the weight of rule 932130 when its words are plain and cannot be the argument of a script call and the value holds no shell operator, line break or bracket beside it. The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Shell and script stay blocked.** One-word remarks behind a callable prefix such as `<b>(new!)</b>`, commands, options, addresses, quotes, separators, substitutions, a mismatching or missing closing tag and a suffix after the pair still count, and no attack on GoTestWAF or any held-out attack is lost.
- **Upgrade note.** Set `managed_signatures.prose_confirmation: off` to restore the previous behaviour of rule 932130 on these remarks.
