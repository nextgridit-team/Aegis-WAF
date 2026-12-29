---
category: Security
title: The operations field of multipart GraphQL uploads joins the literal inspection
---

- **Operations field inspected.** The `operations` field of a multipart GraphQL upload is read as JSON when it parses — one operations object or an array of them for a batched upload — and the string literals of the GraphQL document its `query` member carries, and the text values of its `variables` member, are run through the attack detectors on their own, wherever the field arrives (multipart form, urlencoded form or query string).
- **Evidence.** A match blocks and appears in `decoded` with chain `graphql_operations`; `graphql_fields` names the field. Nothing is confirmed and no weight is waived: the raw argument keeps scoring exactly as before, and the values are inspected in the same bounded batches as the other literal passes (`literal_limit`, Block rejects).
- **Upgrade note.** No configuration change is needed. It applies to every policy with `graphql_confirmation` on, which is the default.
