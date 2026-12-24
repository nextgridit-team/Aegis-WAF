---
category: Changed
title: Texts that mention a file such as package.json are no longer refused
---

- **File names in a text pass by default.** CRS rule 930120 looks for the names of well-known files anywhere in an argument, so `package.json is missing` or `Please edit config.yml` was refused. Prose confirmation now sets aside file names that stand as words in a text and searches the rule's own list again in the rest.
- **File access still blocks.** Values that are only a file name or a path, absolute paths, parent directories, URLs, backslashes and escapes count as before. So do names behind an option, a redirect, a program or statement that reads files, or an unknown word at the start of a line or behind `;`, `|` or `&`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and 930120 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. An application that opens a file named by a whole sentence, or runs a field as a command, should keep the option off or validate that field.
