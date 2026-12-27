---
category: Fixed
title: Job advertisements with an everyday word that is also a command name are no longer refused
---

- **Ordinary sentence words pass by default.** CRS rules 932230, 932235, 932250 and 932340 read everyday words such as `time`, `make`, `split`, `watch`, `who`, `tail` and `touch` as Unix command names. Prose confirmation now sets such a word aside when it stands in an ordinary sentence: behind a comma or other sentence punctuation, behind a semicolon or ampersand whose clause is a sentence, or as `time` behind an ordinary word or inside a hyphenated word, and only when the rest of the line is plain words with no command name or command syntax and no reading of the line finds redirection, assignment or an empty quoted word before it. Sentences such as `Full-time cook wanted, time off in lieu, make great food`, `Work any time, set your own pace, split tips` and `Overtime paid, holiday time paid, join us; tail coats provided` pass in form, query and JSON requests.
- **Commands still block.** Options, paths, pipes, separators, assignments, redirection, quotes and command names in the rest of the line keep their weight, alone and beside an advertisement sentence, and every command rule kept its refused cases in the systematic before and after comparison.
- **Evidence.** Hits stay in the rule IDs; the waived rule IDs are listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal, now also for rule 932340.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
