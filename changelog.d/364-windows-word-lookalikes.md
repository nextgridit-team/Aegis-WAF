---
category: Changed
title: Lines that begin with San Francisco, Microsoft or Update are no longer refused
---

- **Ordinary words are no longer taken for Windows commands.** CRS rules 932125, 932370 and 932380 look for the names of Windows programs and PowerShell aliases after a line break and ignore case, so an address with the line `San Francisco`, a heading such as `II. Results` or a message with `Update: the meeting moved` was refused. Their weight on a request argument of at most 16 KiB is no longer counted when the rule matches only listed words that begin a line and go on as a sentence.
- **Commands still count.** Windows ignores case, so words that are also programs, such as Print, Replace or Excel, are set aside only on lines without options, paths, file names, addresses, variables and brackets. Del, MD, CD, Reg, Control and all other names always count, and so does everything behind `;`, `&` or `|`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The rules stay in the evidence and are listed in `prose_waived_rule_ids`. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
