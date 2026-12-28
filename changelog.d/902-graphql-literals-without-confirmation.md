---
category: Security
title: GraphQL text values are inspected whatever the graphql_confirmation setting
---
- **The `graphql_confirmation` setting decides only the grammar-weight waiver.** With `off`, a document still scores exactly as CRS scores it and nothing is confirmed, but the string literals of every document the reader reads — including the `operations` field of a multipart GraphQL upload — are collected and inspected the same way as with `on`.
- **Upgrade note.** Policies with `graphql_confirmation: off` inspect the text values of GraphQL documents now; operators may see new refusals from those policies.
