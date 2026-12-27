---
category: Security
title: A request value made of command substitutions is scored in more shapes and placements
---

- **More shapes score.** A value that consists only of command substitutions in backticks now contributes a critical anomaly score when the argument text spans lines and when several substitutions make up the whole value, separated by nothing or whitespace. The name must still be followed by the closing backtick or whitespace, names match case-sensitively, and a value with prose around a span is unchanged.
- **More placements score.** The rule now reads request headers (a header value the argument pass does not inspect, such as a browser-controlled header), cookie values and names, and XML body elements and attributes, beside the arguments, argument names and request bodies it already read. A whole-value substitution in any of these placements is scored the same way.
- **Documentation text passes.** A backtick-quoted word inside a sentence keeps passing in every placement: a header, cookie or XML value holding a documentation sentence with code spans is not a value that consists only of substitutions, and multiline documentation text keeps passing.
- **Evidence and measurement.** The `code-span-commands` held-out set gained 12 attack cases and 5 benign look-alikes recorded before this change, each screened as missed (attacks) or allowed (look-alikes) on the default branch; with the change every attack is blocked through the pack rule and every benign look-alike is allowed. The pack's held-out walker keeps its verdicts for every other recorded set, and the engine tests cover each shape and placement in both directions.
- **Upgrade note.** No configuration change is needed. The rule is part of the community detection pack, which default policies enable; an operator can narrow or exclude rule 600200 like any other rule.
