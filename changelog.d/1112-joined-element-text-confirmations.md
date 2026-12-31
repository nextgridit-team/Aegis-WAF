---
category: Fixed
title: The new check of joined element text keeps ordinary HTML saves allowed
---
- **Most ordinary HTML and XHTML saves still pass.** This version also inspects the text an application joins from an XML document. Such joined text derived from a request value is judged by its own text with the same confirmations a request argument gets, so newsletter links with several parameters, an ampersand entity between words, inline tags inside ordinary words and indented pages stay allowed as in v1.0.1. An inline tag inside a word whose joined text then reads as an event handler assignment (rule 941120) is now refused, as the same plain text is. Rule hits stay in the evidence and are listed in `prose_waived_rule_ids` when their weight is not counted.
- **Split commands and script payloads still block.** The element text channel never allows a value its plain argument form refuses, apart from the listed clause words a command of that name cannot harm with, and values Aegis decodes from Base64 or another layer are never confirmed through their source.
