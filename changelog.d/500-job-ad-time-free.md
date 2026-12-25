---
category: Changed
title: Job advertisements that mention working time and a free perk are no longer refused as shell commands
---

- **Job advertisements pass by default.** CRS rules 932230 and 932250 read the word `time` in a job advertisement as a Unix command prefix, so sentences such as `Full time or part time, 5-day week, no split shifts. We offer: fair pay, free meals, a team that laughs.` were refused as shell commands. Prose confirmation now runs the same sentence check for 932230 and 932250 as for 932235, replacing ordinary sentence words before each rule's own pattern is checked again.
- **Shell commands still block.** Where a command name can follow `time` on its line, in any position or spelling the rules read, or a redirection sign stands before it, the word keeps its weight, alone and beside an advertisement sentence; options, paths, separators, line breaks and command names after an ordinary sentence word keep theirs as before, as do every existing held-out attack and every GoTestWAF attack.
- **Evidence.** The hits stay in the rule IDs and the waived rule IDs are listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
