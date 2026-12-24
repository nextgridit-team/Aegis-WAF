---
category: Changed
title: GraphQL variables named like database operators are no longer blocked
---

- **GraphQL requests with variables such as `$where`, `$in` or `$type` pass again with the detection pack on.** The pack's rules for database operators (600000, 600001) matched those names in the `query` argument and reached the default threshold alone. GraphQL confirmation now leaves these two rules out on a value that parses as a GraphQL document, as it already did for the matching CRS rule (942290). A `$` in any key of the JSON body keeps the weight. Operators in the request's `variables`, in string literals, in other fields and in text that is not valid GraphQL still count.
- **Evidence.** The hits stay in the rule IDs and are listed in `graphql_waived_rule_ids`.
- **Upgrade note.** Applies wherever `managed_signatures.graphql_confirmation` is `on`, the default. Set it to `off` to count every hit on GraphQL documents.
