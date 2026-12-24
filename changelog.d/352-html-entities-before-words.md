---
category: Changed
title: Editor HTML with &amp; or &nbsp; before ordinary words is no longer refused
---

- **"Sales & Service" and its HTML form pass by default.** CRS 932235 reads `&` and `;` as the start of a command, so text such as `<p>Sales &amp; service</p>` or `caf&eacute; mail` was refused. Prose confirmation now sets aside a capitalised ordinary word behind an ampersand or entity, and a lower-case one behind an entity when only plain words stand between it and the closing tag of a common text element. The rule's own pattern runs again on the rest.
- **Commands still block.** Options, paths, quotes, comments, separators, substitutions and line breaks before the closing tag count as before, and so do lower-case words outside of such an element. A word also still counts when another entity follows it in the same sentence.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
