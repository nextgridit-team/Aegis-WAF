---
category: Fixed
title: Texts with ${name} placeholders are no longer refused
---

- **Notification templates, mail merges and translations pass by default.** Administrators type values like `Hi ${name}` or `finished after ${duration} s`; CRS read `${...}` as a shell expression (932130) and a PHP variable (933135), so saving such text was refused. The new `managed_signatures.template_confirmation` option (`on`, default, or `off`) does not count those two rules on an argument whose every value holds at least one placeholder that names something — `${name}` or `${a.b}`, a plain name or a dotted path — with every `$` of the value belonging to one; a value with no placeholder at all never qualifies.
- **Everything that can mean something still blocks.** Operators (`${x:-y}`), calls, brackets, nested placeholders, lookups such as `${jndi:…}`, names a shell or runtime fills (`${IFS}`, `${class}`, …), a bare `$HOME` word, and any hit beside a placeholder keep their weight, as does every other rule.
- **Evidence.** The hits stay in the rule IDs, are listed in `template_waived_rule_ids` and add the `template_confirmed` signal.
- **Separate cause.** Translation texts with ICU message syntax (`{count, plural, …}`) are still refused by 942550; that rule reads them as JSON operators and is a different cause (tracked separately).
