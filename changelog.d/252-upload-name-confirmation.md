---
category: Changed
title: Upload file names with an apostrophe or semicolon are no longer refused
---

- **Names such as `Mary O'Neill.pdf` upload by default.** CRS 920120 refuses any upload whose file name contains an apostrophe or a semicolon. The new `managed_signatures.upload_name_confirmation` option (`on`, default, or `off`) does not count that rule on file names when every part header has the exact form browsers send and every such name is ordinary: apostrophes inside or directly after words, semicolons only before a number, and no file extension in front of either. Names that hide a second name or file type, or that carry SQL, shell or script text, count as before, and so do names with `=`, `&`, `"`, `\` or `%` beside an apostrophe or semicolon. Because 920120 was the only default rule that stopped SQL text in file names, confirmed names now also run through the CRS attack detectors.
- **Evidence.** The hit stays in the rule IDs, is listed in `upload_name_waived_rule_ids` and adds the `upload_name_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that passes file names unescaped to a database or a shell should fix that, and can set `managed_signatures.upload_name_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.
