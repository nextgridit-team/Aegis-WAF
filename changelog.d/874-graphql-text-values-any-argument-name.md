---
category: Security
title: GraphQL text values are inspected whatever argument name carries them
---

- **Always inspected.** The string literals of a GraphQL document written with an escape are inspected whatever argument name carries the document — query string, form field, JSON body, nested object or batch element at any index — whether or not the argument confirmed. An escaped value is decoded only by the document's own grammar, so the literal pass is what reads it; a value without an escape stands in the argument as it is and is read by the main pass there, exactly as before.
- **Braced escapes read at any digit count.** A braced escape is read with any number of digits, as the grammar sets none; leading zeros count for nothing and only the value is limited.
- **Also inspected when the reader refuses.** A value the document parser refuses — over one of its limits or outside its grammar — still has the literals it wrote with an escape read, by the lexer alone in one linear pass, and inspected; an invalid escape is kept as it stands and an unterminated literal ends only at its own position. The parser's limits and its confirmation conditions are unchanged, and the literals count toward the same envelope bound every literal pass follows.
- **Evidence.** `graphql_fields` now names every argument whose literals were inspected, whatever its name; `graphql_waived_rule_ids` and the `graphql_confirmed` signal still report the confirmed documents whose grammar weight was not counted toward the threshold.
- **Upgrade note.** No configuration change is needed. It applies to every policy with `graphql_confirmation` on, which is the default.
