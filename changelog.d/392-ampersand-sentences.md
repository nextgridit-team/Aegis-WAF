---
category: Changed
title: Sentences such as "parts & service in Exampleton" are no longer refused
---

- **More everyday sentences pass by default.** CRS 932235 also reads lower-case words behind `;` or `&` as commands, so "Sales & service for bikes", "Cut & paste the text" and "We tried twice; make sure the door is open" were refused. Prose confirmation now sets such a word aside when a shell could do nothing with it: a word such as "the" or "sure" follows one of eleven listed commands, or a comma or another sign stands directly behind the word. "Last time", "second time" and similar phrases are recognised as well.
- **Commands still block.** The rest of the clause must be plain words. Options, paths, file names, quotes, variables, assignments, pipes and redirections count as before, and so does any command in front of or behind the clause. Words such as find, head, tail, install and mail still count behind these signs, because their commands could still read, copy or send something.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
