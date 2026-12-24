---
category: Changed
title: Texts that mention HTTP/1.1 or HTTP/2 are no longer refused
---

- **Protocol versions in text pass by default.** CRS 921130 guards against response splitting and matches `http/` and a digit anywhere, so tickets, release notes and browser network error reports that name a version were refused. Prose confirmation now leaves this rule's weight out when the text cannot split a message.
- **Splitting still blocks.** That needs a line break. The weight counts as before when a line after the first begins like a header, a status line, a request or markup, when `HTTP/1.1` ends a line as in a request, when a line break is encoded, and for HTML documents, field names, headers and values above 64 KiB. A text with lines such as `Browser: Firefox` next to a version is therefore still refused.
- **Repeated parameters.** Prose confirmation now checks an argument once per request, however many values and rule hits it has.
- **Evidence.** The hit stays in the rule IDs, is listed in `prose_waived_rule_ids` and adds the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, which is on by default, also for existing policies. Setting it to `off` restores the previous behavior, together with the rest of prose confirmation.
