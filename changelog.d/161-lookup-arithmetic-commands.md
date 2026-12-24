---
category: Added
title: The detection pack catches lookup and arithmetic commands outside the CRS PL1 lists
---

- **New pack rules 600080–600082 (class `shell-commands`).** Each needs a shell separator or substitution (`;` `|` `&`, newline, backtick, `$(`) right before the command. 600080 covers `getent` with an NSS database name (`hosts`, `passwd`, `shadow`, …). 600081 covers `dig`, `host`, `drill`, `nslookup` or `resolvectl query` with a dotted host name, after options. 600082 covers Windows `set /a` with an arithmetic expression. Prose such as "; host the dinner" or "plan && set a goal" does not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field where users paste shell sessions (for example a support form) can now score. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
