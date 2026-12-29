---
category: Security
title: The operations field reader descends member values
---
- **Every operations object of the operations JSON is inspected.** The `operations` field of a multipart GraphQL upload is now read with a single walk over its JSON text that surfaces every operations object the value holds, wherever in its containers the object sits — an array element at any array depth, or a member value of another operations object at any depth of both container kinds: the string literals of the documents its `query` members carry, and the text values of its `variables` members, run through the same detectors as before, in the same bounded batches and under the same per-value bounds, without confirming anything. The reading work stays proportional to the value's size at every nesting depth, inside the JSON decoder's own nesting bound.
- **Upgrade note.** Policies see no change for ordinary uploads; only requests whose operations value nests its objects inside the member values of other operations objects can newly refuse, and a compliant client sends an object or an array of objects.
