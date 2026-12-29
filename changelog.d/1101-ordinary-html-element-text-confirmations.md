---
category: Fixed
title: Ordinary HTML and XHTML saves no longer block on their joined element text
---
- **Derived element text keeps the confirmations of its source value.** The joined text and element text that Aegis inspects for XML documents and HTML values in request fields now gets the same sentence, prose and markup confirmations as the value it came from, with the derived text itself checked for active content. Ordinary newsletter links with several parameters, `&amp;` between words, inline tags split inside a word and indented XHTML pages pass again, while a split command, event handler or script payload still blocks.
- **Joined XHTML text with line breaks is prose.** Element text that carries the document's line breaks and indentation is read as ordinary prose after white space normalization, so an indented XHTML page is no longer refused for a prose keyword phrase.
