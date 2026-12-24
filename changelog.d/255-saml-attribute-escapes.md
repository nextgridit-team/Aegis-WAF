---
category: Changed
title: SAML attributes named mail and values with an ampersand no longer count as shell commands
---

- **More sign-ins pass by default.** CRS read the markup around a value as shell syntax, so an attribute named `mail` or a department called `Sales & Service` was refused as command injection (932235). The values of a confirmed SAML message are now decoded and inspected one by one, like form fields, and the remaining markup is inspected as well.
- **No rule is waived.** Every detector runs on every part, and commands in names and values still block. A message with more than 256 different values is inspected as one text, as before.
- **Upgrade note.** Part of `managed_signatures.saml_confirmation`, which is on by default, also for existing policies; `off` restores the inspection of the whole message. Values are now also matched by rules that look at the start of a field, so SQL or a command that fills a whole attribute value can be refused where it passed before.
