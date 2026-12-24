---
category: Added
title: Declared field content types for shell, SQL, code and markdown
---

- **Operators can declare what a request field holds, and each type sets aside only its own rule families.** Application field declarations now accept `shell` (CRS 930 and 932), `sql` (CRS 942), `code` (930 and 932; no blanket 941 XSS waiver) and `markdown` (CRS 930 and 932 plus 941100 and 941160 for fenced code and inline HTML), beside the existing `rich-text` type, which is unchanged (#230). The mapping is fixed in code, documented and tested; an unknown content type or location waives nothing. A declaration covers its own location only: a match is set aside only when every location carrying the field name is declared for the matched rule, and a name that also occurs in an undeclared location keeps its weight.
- **Waived matches still produce evidence.** `managed_signatures.field_declaration_waivers` names each declaration (`path_prefix`, `location`, `field_name`, `content_type`) and the `waived_rule_ids` it claimed; the waived hits stay in `rule_ids`, and non-rich-text declarations add the `field_declaration_waived` signal. `rich-text` declarations keep `rich_text_waived_rule_ids` and `rich_text_waived`. The policy keeps its `declarations` switch and `declaration_content_types` allowlist (now exposing all five types in the policy editor).
- **Upgrade note.** No declaration, no change: the default settings keep every request scored as before. Declarations are off by default per policy only through `declarations: off`; an existing rich-text declaration behaves exactly as it did.
