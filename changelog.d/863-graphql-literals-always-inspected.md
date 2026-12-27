---
category: Security
title: Text values in GraphQL requests are always inspected
---

- **Always inspected.** The string literals of every GraphQL document Aegis reads from a request argument — query string, form field, JSON body or batch element — are run through the attack detectors on their own, whether or not the argument confirmed and whatever the rest of the request matched.
- **Evidence.** `graphql_fields` now names every argument whose literals were inspected; `graphql_waived_rule_ids` and the `graphql_confirmed` signal still report the confirmed documents whose grammar weight was not counted toward the threshold.
- **Upgrade note.** No configuration change is needed. Default policies enable GraphQL confirmation; text values that the detectors refuse were already refused inside confirmed documents.
