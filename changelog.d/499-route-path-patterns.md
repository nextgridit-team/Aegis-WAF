---
category: Changed
title: API gateway route path patterns are no longer refused as LDAP filters or shell expressions
---

- **Route path patterns in configuration fields pass by default.** API gateway, proxy and redirect settings hold a path pattern such as `^/v[12]/orders(/.*)?$`. Detection pack rule 600010 reads the bracketed group as an LDAP filter and CRS rule 932130 reads the character class behind a slash as a shell expression, so the request was refused at the default threshold. Prose confirmation now leaves the weight of those two rules out when every value of the argument is a route path pattern, or holds none of the signs of either rule, and at least one is a pattern of at most 4 KiB: it begins with `/` or `^/`, holds another path separator, and uses only path characters, character classes, groups with non-empty alternatives and quantifiers, with `^` only at the start, `$` only at the end and groups nested at most eight deep.
- **Attacks still block.** LDAP filters such as `(&(objectClass=person)(uid=*))`, shell expressions such as `>(id)`, `$(...)` and `/v[12]` outside a path-pattern shape, a pattern with a quote, semicolon, backslash, percent sign or comment marker (`#`, `/*`, `//`, `--`), and any attack beside a pattern count as before. Values over the size bound, groups over the depth bound and malformed classes, groups, alternatives or counts fail closed.
- **Evidence.** The hits stay in the rule IDs and 600010 and 932130 are listed in `prose_waived_rule_ids` when their weight was left out.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation.
