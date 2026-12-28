---
category: Security
title: The operations field of a multipart GraphQL upload is read member by member
---
- **Every member of the operations JSON is inspected.** The `operations` field of a multipart GraphQL upload is now unwrapped with a member-by-member read of its JSON text, in the order the JSON writes the members: an operations object that writes a member name more than once contributes every one of its values, at every depth, in the single-object and batched array forms and in every placement the field can arrive in. The string literals of the documents its `query` members carry, and the text values of its `variables` members, run through the same detectors as before, in the same bounded batches and under the same per-value bounds, without confirming anything.
- **Upgrade note.** Policies see no change for ordinary uploads; only requests whose operations value writes a member name more than once can newly refuse, and a compliant client does not write one.
