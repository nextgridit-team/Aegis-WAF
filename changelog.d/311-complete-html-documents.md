---
category: Changed
title: Complete HTML documents and HTML comments are no longer refused
---

- **Documents and comments pass by default.** Mail, page and report editors save whole documents (`<!DOCTYPE html><html>…</html>`) and leave comments such as `<!-- Header -->` or `<!--more-->` in the text. Several rules refused them (921130, 941100, 941130, 941180, 941250, 941260). Markup confirmation now accepts them when everything in the value is inert, and also accepts the `role` attribute.
- **Active content still blocks.** The document tags must come in their order and be closed. The weight counts as before for scripts, style sheets, links to files, event handlers, `<base>`, a `<meta>` tag that redirects, sets a cookie or policy or names another charset, for conditional, server-side include and data-binding comments, and for a document behind a line break or together with a status line, as in response splitting.
- **Evidence.** The hits stay in the rule IDs, are listed in `markup_waived_rule_ids` and add the `markup_confirmed` signal.
- **Upgrade note.** Part of `managed_signatures.markup_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of markup confirmation.
