---
category: Changed
title: Well-known-text geometry literals are no longer refused as SQL function calls
---

- **Geometry literals pass by default.** Rule 942151 (SQL function names) read `POLYGON((9.98 53.55, ...))`, `LINESTRING(...)`, `MULTIPOINT(...)`, `GEOMETRYCOLLECTION(...)` and the other well-known-text types as calls to SQL functions, so map and geometry imports were refused. The weight of the rule on an argument is no longer counted when every value is one geometry literal of the seven well-known-text types: an optional dimension marker, `EMPTY`, or coordinate numbers, commas and parentheses in the shape its type requires, and only a geometry collection may hold nested literals, up to depth 8.
- **SQL still blocks.** A geometry name in any other position, a call whose parentheses hold anything but coordinate numbers, a subquery, a quote, a comment, an escape, a semicolon, extra text and a second geometry count as before, alone and beside such a literal. Coordinates must be decimal numbers, 2 to 4 per point, with no letter or operator between them.
- **Evidence.** The hit stays in the rule IDs and is listed in `prose_waived_rule_ids`.
- **Upgrade note.** Part of `managed_signatures.prose_confirmation`, on by default for every policy with managed signatures, including existing ones. Setting the option to `off` restores the previous behavior, together with the rest of prose confirmation. To keep refusing geometry literals in one application only, use a separate policy there.
