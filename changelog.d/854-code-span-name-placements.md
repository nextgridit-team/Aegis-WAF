---
category: Security
title: Command substitution as a whole request value is scored in three more placements
---

- **More placements score.** The code-span rule of the community detection pack now reads multipart part file names and request header names beside the placements it already read, and JSON body object keys join the inspection as arguments (json_key.<n>) the same way path segments and application-defined header values do. A whole-value command substitution in any of these placements contributes a critical anomaly score like a form value does.
- **Documentation text passes.** A backtick-quoted word inside a longer file name, a header name that is a span of ordinary words, and a JSON object key holding a documentation sentence with code spans keep passing; ordinary identifier-shaped JSON keys are not inspected at all.
- **Bounds.** A JSON body with more than 64 keys that carry syntax, or one longer than 4 KiB, records inspection `json_key_limit` and rejects in Block, like the header and path channels.
- **Evidence and measurement.** The `code-span-commands` held-out set gained 6 attack cases and 5 benign look-alikes recorded before this change; with the change every attack is blocked through the pack rule and every benign look-alike is allowed. The pack's held-out walker keeps its verdicts for every other recorded set, and the engine tests cover each placement in both directions.
- **Upgrade note.** No configuration change is needed. The rule is part of the community detection pack, which default policies enable; an operator can narrow or exclude rule 600200 like any other rule.
