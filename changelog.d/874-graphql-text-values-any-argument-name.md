---
category: Security
title: The inspection of text values in GraphQL requests covers more requests
---

- **More requests covered.** The text values of GraphQL requests are inspected whatever argument carries the request, and also when it is very large or not a complete document. The limits of the GraphQL reader now only decide which requests keep the reduced scoring.
- **Evidence.** `graphql_fields` names every argument whose text values were inspected.
- **Upgrade note.** No configuration change is needed. It applies to every policy with `graphql_confirmation` on, which is the default.
