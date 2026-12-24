---
category: Changed
title: Lines that begin with Find, Look or Install are no longer refused
---

- **Ordinary messages pass by default.** CRS 932235 looks for some 500 Unix command names after a line break and ignores case, so a message was refused when one of its lines began with "Look at the numbers" or "Install the shelf". It also read the word "time" in a sentence as a command. Prose confirmation now sets such words aside and runs the rule's own pattern again; the weight is left out only when nothing else matches.
- **Commands still block.** Only capitalized ordinary words at the start of a line are set aside, and only when the line goes on as a sentence, without options, paths, wildcards, variables, pipes or redirections. Commands in lower case, after a separator or beside such sentences count as before.
- **Case-insensitive systems.** Unix command names are case-sensitive. If your application runs shell commands on a file system that ignores case (macOS), a capitalized command with plain words as arguments is no longer counted by this rule.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
