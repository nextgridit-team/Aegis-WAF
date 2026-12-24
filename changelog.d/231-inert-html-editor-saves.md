---
category: Changed
title: Inert HTML in editor saves no longer counts as XSS
---

- **Ordinary CMS and editor saves pass by default.** CRS scores any `style` attribute (941100), any image or styled section (941160) and any HTML comment (941180) as XSS, so visual-editor, newsletter and WordPress block-editor saves reached the default threshold. The new `managed_signatures.markup_confirmation` option (`on`, default, or `off`) does not count those three rules on a request argument when a strict allowlist parser shows that the whole value is inert: only structural and text elements and images, listed attributes, `http`, `https`, `mailto` or same-site links, image files without a query, listed style properties with plain values, and WordPress block comments. Both the raw value and the text CRS matched after decoding must be inert. Anything else counts as before: scripts, event handlers, script URLs, forms, frames, SVG, `position` or `url()` styles, unquoted attributes, other comments, and values over 64 KiB or 4,000 tokens. Every other rule still counts on these values.
- **Evidence.** The hits stay in the rule IDs, are listed in `markup_waived_rule_ids` and add the `markup_confirmed` signal. A field declared in `rich_text_fields` keeps reporting `rich_text_waived`.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that must refuse all HTML in its fields should set `managed_signatures.markup_confirmation` to `off`, which restores the previous behavior. In stacked policies, `off` in any of them applies.
