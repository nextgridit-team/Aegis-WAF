---
category: Changed
title: Links with type=file and tags with class="column" are no longer refused
---

- **Pasted links and editor markup pass by default.** CRS 932235 also looks for Unix command names after `=`, so campaign links with `utm_source=post`, list links with `type=file` and tags with `class="column"` or `alt="mail"` were refused. Prose confirmation now sets aside plain parameter values in `http` and `https` links and plain attribute values in the tags that markup confirmation allows, and runs the rule's own pattern again on the rest.
- **Commands still block.** Separators, paths and substitutions inside a link or tag, text around them, other tags, and options that take a program (`--exec=bash`) count as before.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default, with the same evidence as #334. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
