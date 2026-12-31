---
category: Changed
title: Theme CSS stylesheets with a relative font import are no longer refused as XSS
---

- **Plain CSS stylesheets with a relative `@import` pass by default.** A theme editor's custom CSS save that begins with a font or theme `@import` was refused by rule 941170, which read the import as an attribute injection. Prose confirmation now leaves its weight out on a request argument of at most 64 KiB when every value is a plain CSS stylesheet: balanced braces, parentheses, brackets, comments and quoted strings, no CSS escape, an at-keyword that starts an identifier and at least one `@import`, and no HTML tag, `javascript:`, `vbscript:` or `data:` URL, or legacy `expression(`, `behavior:` or `-moz-binding` form, checked as written and as CRS decodes it, each with comments and blanks removed. A relative import passes; a remote `@import` host needs a `theme-css` declaration that names it (#769).
- **What still blocks.** An unbalanced or unterminated comment, string or bracket, a quote or bracket that breaks out of the stylesheet, a comment that joins the parts of a word, a script or data URL, an HTML tag or event handler, a legacy active-CSS form, a second value that is not a plain stylesheet, or a match elsewhere in the request keeps the weight. Every other rule, including the other XSS rules, counts as before.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal, under the existing `managed_signatures.prose_confirmation` setting (`on` by default; `off` in any stacked policy applies).
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.prose_confirmation` to `off` to restore the previous behavior.
