---
category: Fixed
title: Ordinary HTML saves no longer count as attacks on joined element text
---
- **Ordinary HTML and XHTML saves pass by default.** Joined element text derived from a request value is judged by its own text with the same confirmations a request argument gets, so newsletter links with several parameters, an ampersand entity between words, inline tags inside a word and indented pages no longer block. One exception: joined text that reads as an event handler still blocks — `Call us <b>on</b>line = yes` joins to `Call us online = yes`, which rule 941120 matches — and the stored list of refused test cases names these. Rule hits stay in the evidence and are listed in `prose_waived_rule_ids` when their weight is not counted.
- **Split commands and script payloads still block.** The element text channel never allows a value its plain argument form refuses, apart from the listed clause words a command of that name cannot harm with, and values Aegis decodes from Base64 or another layer are never confirmed through their source.
