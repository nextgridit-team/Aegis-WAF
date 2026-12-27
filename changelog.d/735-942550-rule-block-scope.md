---
category: Changed
title: The stored JSON SQL expression is read from rule 942550's own block
---
- **The placeholder confirmation's lookup of the set's stored JSON SQL expression is scoped to the rule it names.** It previously returned the first file of the set, in map order, that mentioned rule 942550 and searched that whole file for the v4.30.0 marker, so the marker inside another rule — or inside a file that is not a rule file — could select the legacy expression. It now walks the `.conf` files in name order and reads only the block of rule 942550 inside them.
- **Upgrade note.** No operator action and no product behaviour change. The marker occurs only inside the 942550 block of the v4.30.0 set and nowhere in the bundled v4.32.0 set, so every set selects the expression it selected before.
