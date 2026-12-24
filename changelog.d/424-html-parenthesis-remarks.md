---
category: Changed
title: HTML with a parenthesis behind a tag is no longer refused as a shell command
---

- **Remarks such as `<p>(from 9 am)</p>` and `<b>Note:</b> (see below)` pass by default.** CRS 932130 looks for shell process substitution such as `>(command)` and matched every angle bracket in front of a parenthesis. Prose confirmation now leaves its weight out when the parentheses hold plain words that a shell could not run.
- **Commands still block**, with or without a tag, also beside or inside such a remark, and so do the rule's other forms: `$(...)`, `${...}`, `$[...]` and `/name[...]`. A tag in front of a single lower-case word, such as `<li>(vegan)`, can still be refused, because a shell would run a program of that name. So can a single word or number behind a word and a tag, such as `Tables<br>(12)`, because script split by tags, such as `alert<x>(1)`, has the same form.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, also for existing policies. The hit stays in the rule IDs, and 932130 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
