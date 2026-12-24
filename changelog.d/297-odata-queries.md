---
category: Changed
title: OData queries are no longer refused as database operators
---

- **OData clients work by default.** CRS 942290 reads `$filter`, `$top` and `$count` as MongoDB operators, and other SQL rules match functions and lists inside a filter (942100, 942151, 942190), so business APIs that use OData were refused. The new `managed_signatures.odata_confirmation` option (`on`, default, or `off`) does not count the SQL injection rules on OData options in the query string, in the URLs of a JSON batch, and on the path segment `$count`, when a strict parser accepts every value.
- **Attacks still block.** Text in string literals is inspected on its own. MongoDB operators, option names used inside other names or in a body, SQL, unknown functions and everything the parser does not accept count as before.
- **Evidence.** The hits stay in the rule IDs, are listed in `odata_waived_rule_ids` and add the `odata_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that does not use OData can set `managed_signatures.odata_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies.
