---
category: Added
title: Larger simulation test batches and stacked exception warnings
---
- **More tests per simulation receipt (item 10).** `simulate_rule_impact` and `propose_change` accept up to 100 `test_payloads` instead of 20, so a larger check fits one receipt and one bounded run. Each test body keeps its 64 KiB bound.
- **Warnings when another policy applies the same rule (item 5).** A policy save or named edit that adds or changes a scoped exception returns `warnings` when another policy in a different client scope on the same application still leaves the rule unexcluded under its managed signatures. The warning names the application, the other policy, the rule IDs and the clients that policy's scope covers; policies in the same client scope compose and do not warn.
