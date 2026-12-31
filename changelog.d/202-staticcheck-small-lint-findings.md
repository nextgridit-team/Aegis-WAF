---
category: Changed
title: Static-check and small correctness findings are cleared in the bot challenge and supporting code
---
- **Numeric HTTP statuses use the standard constants.** The bot challenge handlers and the metrics endpoint now pass `http.Status*` constants instead of numeric literals, so every response keeps the same status.
- **Small correctness findings are fixed without behavior change.** Notification URL validation and the region dashboard express their rejection conditions in positive form, endpoint rate normalization uses a direct struct conversion, the network access check drops a redundant initial assignment, and the bot challenge renderer no longer takes an unused request parameter. Its four call sites are updated.
- **Evidence.** At the commit carrying this change, the strict profile reports 0 of these findings in the six changed files (down from 22 findings: 16 staticcheck, 1 unparam, 1 wastedassign and 2 revive findings on the changed declaration line). Whole-repository totals move from 1738 to 1718 with no other file changing its findings. Focused package tests pass on the changed tree.
