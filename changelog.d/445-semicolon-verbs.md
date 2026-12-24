---
category: Changed
title: Sentences such as "The date is wrong; update it." are no longer refused as SQL
---

- **Verbs behind a semicolon pass by default when they are part of a sentence.** CRS rule 942350 reads a semicolon and a verb such as `update`, `delete` or `select` as a second SQL statement, and 932370 reads `update` there as a Windows program. The weight of 942350 is now left out when no verb in such a place can begin a statement: a word such as `the` or `another` with a further word follows, a pronoun such as `it` that ends the sentence or goes on with ordinary words, or a second verb as in `update or drop it`.
- **Statements still block.** Each verb is judged on its own. A verb with its object directly behind it (`; delete members`), an alias (`; delete it from members it`), comments and encoded characters count as before.
- **Evidence.** The hits stay in the rule IDs and are listed in `prose_waived_rule_ids`.
- **Upgrade note.** Both are on by default for every policy with managed signatures, including existing ones. The check for 942350 is part of `managed_signatures.prose_confirmation_structured`, the one for 932370 of `managed_signatures.prose_confirmation`. Setting `prose_confirmation` to `off` restores the previous behavior for both.
