---
category: Added
title: The detection pack catches NoSQL server-side JavaScript injection
---

- **New pack rules 600070–600072 (class `nosql-server-js`).** They score a value that carries server-evaluated JavaScript into a NoSQL context. 600070 covers a statement separator, a timer variable and a loop (a busy-wait stall). 600071 covers `this.<field>` used as a predicate at the start of a value or after a quote, `||`, `&&` or `;return` breakout. 600072 covers database and map-reduce helpers applied to the document or a collection (`db.<coll>.find(`, `db.getCollectionNames(`, `emit(this`, `tojson(this`, `Object.keys(this)`).
- **Upgrade note.** Policies with `managed_signatures.detection_pack` on, the baseline default, get these rules with the next community feed release. A field that legitimately carries MongoDB shell code now scores. Exclude the rule IDs, scoped to that field, or turn `detection_pack` off to restore the previous behaviour.
