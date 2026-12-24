---
category: Changed
title: Calculations such as (250-25)*1.19 or sqrt(16) are no longer refused as SQL
---

- **Calculations and function definitions pass by default.** libinjection (942100) and the CRS rules 942151 and 933160 read brackets and mathematical functions as SQL or PHP. Their weight on an argument is no longer counted when each of its values is one calculation: numbers, variables of one letter, arithmetic signs, brackets and a fixed list of functions, for example `sqrt(3^2+4^2)`, `sin(30°) = 0.5` or `f(x) = 2*sin(x) + 1`.
- **SQL still blocks.** Other names, texts, subqueries, comments and functions such as `sleep` count as before, and so does everything before or behind a calculation. A comparison of plain numbers such as `log(1000) = 3` is still refused, because `abs(1)=1` is a condition that is always true.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing calculations in one application only, use a separate policy there.
