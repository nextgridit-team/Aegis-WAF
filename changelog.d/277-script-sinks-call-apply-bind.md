---
category: Added
title: The detection pack catches script sinks invoked through call, apply and bind
---

- **New pack rules 600090–600092 (class `modern-xss`).** A script sink (`alert`, `confirm`, `prompt`, `print`, `eval`, `setTimeout`, `setInterval`, `execScript`, `Function`) invoked indirectly now scores. 600090 covers the sink, optionally in parentheses or a comma expression, followed by `.call(`, `.apply(` or `.bind(`. 600091 covers `Reflect.apply(` naming a sink. 600092 covers `call.call(` or `apply.call(` naming a sink. Whitespace and short `/* */` comments around the dot are allowed. The receiver must be the sink, so `fn.call(this)` and `(handler).apply(ctx, args)` do not match.
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field that carries JavaScript invoking these functions now scores. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
