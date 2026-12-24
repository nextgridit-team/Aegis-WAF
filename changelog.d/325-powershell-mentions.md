---
category: Changed
title: Texts that mention PowerShell are no longer refused
---

- **Mentions pass by default.** CRS 932120 looks for the word `powershell` and 420 PowerShell command names anywhere in an argument, so job advertisements, tickets and phrases such as "the new-item page" were refused. Prose confirmation now leaves this rule's weight out when no value can run a listed command.
- **Commands still block.** The weight counts as before when a listed name begins a value or stands behind a separator, a bracket, a quote or a redirection, directly or through a program that starts others (`start`, `sudo`, `cmd /c`), and when the text holds escapes, shell variables or options beside the name. Titles that begin with the word, such as `PowerShell basics`, are therefore still refused; `PowerShell: basics` and `PowerShell` alone pass.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
)
