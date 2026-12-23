---
category: Changed
title: URLs that end in a .com domain or e-mail address are no longer refused
---

- **Domains in paths pass by default.** CRS 920440 refuses restricted file extensions, and its list holds `.com` for DOS programs. URLs such as `/dns/zones/example.com` and `/users/dana@example.com` were refused, while the same URLs with `.org` passed. The new `managed_signatures.domain_confirmation` option (`on`, default, or `off`) does not count this rule when the path ends in a domain name or e-mail address.
- **Programs and other extensions still block.** The weight counts as before for the names of DOS programs (`command.com`), for paths through directories such as `cgi-bin` or `scripts`, for encoded names, and for every other extension, such as `example.com.sql` or `example.com.key`. A `.com` program under another name, in another directory, looks like a domain and is no longer refused by this rule.
- **Evidence.** The hit stays in the rule IDs, is listed in `domain_waived_rule_ids` and adds the `domain_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.domain_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.
