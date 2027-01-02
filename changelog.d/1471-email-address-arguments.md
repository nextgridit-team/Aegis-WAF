---
category: Fixed
title: E-mail addresses in arguments no longer count as file access
---

- **Ordinary e-mail addresses pass by default.** CRS rule 930120 looks for the names of well-known files anywhere in a request argument, and several of them are dot names such as `.boto`, `.envrc` or `.htaccess`, so `miss.boto@gmail.com` as a query, form or JSON value, or in an inspected header such as `X-Filename`, was refused as file access. Prose confirmation now leaves out the weight of 930120 when every raw value of the matched argument and the value the rule matched is one complete ASCII e-mail address: `local@domain` of ASCII letters and digits, the local part also `.`, `_` and `-` with no leading, trailing or repeated dot, dot-separated domain labels that do not begin or end with `-`, a top-level label of two or more letters, at most 254 bytes in all, 64 in the local part and 63 in a label. Application-defined header values and URL path segments that Aegis inspects as arguments count the same way; a URL path that names a listed file is still refused by rule 930130.
- **Look-alikes still block.** An address beside a path, a command or other text, a slash, backslash, quote, escape, control character or non-ASCII byte, a malformed address, a repeated parameter whose other value is not an address, a dot-name in an argument name or cookie, and matches of any other rule keep their weight.
- **Evidence.** Rule 930120 stays in the rule IDs and is listed in `prose_waived_rule_ids` with the `prose_unconfirmed` signal.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures. Setting it to `off` restores the previous behavior together with the rest of prose confirmation.
