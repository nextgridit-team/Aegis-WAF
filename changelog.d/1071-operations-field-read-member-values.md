---
category: Security
title: The operations field reader descends the values of its query and variables members
---
- **Every operations object of the operations JSON is inspected.** The `operations` field of a multipart GraphQL upload now also surfaces the query members of objects nested inside the value a query or variables member carries: the string literals of the documents those members hold run through the same detectors as before, in the same bounded batches and under the same per-value bounds, without confirming anything. The reading work stays proportional to the value's size at every nesting depth, inside the JSON decoder's own nesting bound.
- **Upgrade note.** Policies see no change for ordinary uploads; only requests whose operations value nests objects inside the value of a query or variables member can newly refuse, and a compliant client sends an object or an array of objects.
