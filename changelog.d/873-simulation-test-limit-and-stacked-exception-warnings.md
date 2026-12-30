---
category: Added
title: Larger simulation test batches and stacked exception warnings
---
- **More tests per simulation receipt (item 10).** `simulate_rule_impact` and `propose_change` accept up to 100 `test_payloads` instead of 20, so a larger check fits one receipt and one bounded run. Each test body keeps its 64 KiB bound.
- **Warnings when another client scope applies the same rule (item 5).** A policy save or named edit that adds or changes a scoped exception returns `warnings` when another client scope on the same application leaves the rule unexcluded once its policies compose: rule exclusions and scoped exclusions union across that scope's enforcing policies. The warning names the application, the scope's lead policy, the rule IDs and the clients that scope covers; policies in the same client scope as the saved one compose with it and do not warn.
