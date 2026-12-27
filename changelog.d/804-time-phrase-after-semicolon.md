---
category: Changed
title: A time phrase behind a semicolon no longer counts as a Unix command on a following line
---

- **Ordinary messages with a time phrase after a semicolon pass by default.** A plain message such as `Last time it took five days; this time nobody answers.` followed by `Please look into it.` was refused as a Unix command injection with rule 932235 after the bundled CRS v4.32.0 update (restored continuation of #745). The sentence check now sets a recognised time phrase (`this time`, `last time`, `the time` and the like) aside when the word in front of `time` follows a semicolon and the rest of its line passes the same plain-words check (#804). The hit stays in the evidence and is listed in `prose_waived_rule_ids`.
- **What still blocks.** Command syntax before the word in front of `time`, a command name as the first word after `time`, a later command that runs, quotes, paths, variables, substitutions, redirections, assignments and values over the size bound keep their weight. The adjacent strict word checks for rules 932230 and 932250 and a time word outside the phrase list are unchanged.
- **Upgrade note.** On by default for every policy with managed signatures. Setting `managed_signatures.prose_confirmation` to `off` counts every hit as before.
