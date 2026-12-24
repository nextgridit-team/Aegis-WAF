---
category: Changed
title: Formulas in LaTeX notation such as $(a+b)^2$ are no longer refused as code
---

- **Common formulas pass by default.** CRS rules 932130, 932280 and 933180 read `$(a+b)^2$`, the index in `$m_{i,j}$` and `$f(x) = 3x - 2$` as shell expressions or PHP calls. Prose confirmation now takes such formulas out of an argument of at most 8 KiB, and leaves the weight of a rule out when the rule finds nothing else there.
- **Code still blocks.** Commands, paths and variables in brackets or braces, a command behind a formula, PHP calls that PHP can parse, and everything beside a formula count as before. A few formulas stay refused, for example those with words in the brackets, or `$(R + 1)$`, because R is a program.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
