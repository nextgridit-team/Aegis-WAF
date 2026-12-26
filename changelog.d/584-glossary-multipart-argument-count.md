---
category: Changed
title: The built-in glossary counts multipart parts against the argument limit
---

- **The help catalogue now matches the documented behaviour.** The body-inspection topic in the built-in glossary, the bundled help page and the dashboard bundle previously listed only JSON values and form parameters as counting against the argument limit. The enumeration now includes every part of a multipart body, fields and file parts together, as implemented and documented since the multipart part limit landed. The generated copies (`docs/glossary.md`, the bundled help page and dashboard assets) are regenerated from the corrected source; no dashboard view changes visually.