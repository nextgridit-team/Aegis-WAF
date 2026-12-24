---
category: Changed
title: Replies that quote the headers of the earlier mail are no longer refused
---

- **Quoted mails pass by default.** Detection pack rule 600020 looks for mail headers at the start of a line, so a reply or note that quotes `From:`, `To:` and `Subject:` of an earlier mail was refused. A mail header section ends at its first empty line. Prose confirmation therefore sets aside `From`, `To`, `CC`, `Subject` and `Reply-To` lines that stand below some text and an empty line, and runs the rule's own pattern again on the rest.
- **Injected headers still block.** Header lines without text and an empty line above them, `BCC` and MIME headers, SMTP and IMAP commands, encoded line breaks, and values that mix kinds of line breaks count as before. So does a value that begins with the quoted headers.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default. The hit stays in the evidence, and 600020 is listed in `prose_waived_rule_ids`. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
