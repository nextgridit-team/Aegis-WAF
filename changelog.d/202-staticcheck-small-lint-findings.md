---
category: Changed
title: Static-check and small correctness findings are cleared in the bot challenge and supporting code
---
- **Numeric HTTP statuses use the standard constants.** The bot challenge handlers and the metrics endpoint now pass `http.Status*` constants instead of numeric literals, so every response keeps the same status.
- **Small correctness findings are fixed without behavior change.** Notification URL validation and the region dashboard express their rejection conditions in positive form, endpoint rate normalization uses a direct struct conversion, the network access check drops a redundant initial assignment, and the bot challenge renderer no longer takes an unused request parameter. Its four call sites are updated.
- **Evidence.** At the commit carrying this change, the strict profile reports none of the findings this slice clears in the six changed files: 20 findings are removed there (16 staticcheck, 1 unparam, 1 wastedassign and 2 revive findings on the changed declaration line) from the 42 those files carried before. The remaining 22 findings in the same files (12 cyclop, 2 funlen, 8 revive) stay for later parts. Whole-repository totals move from 1738 to 1718 with no other file changing its findings. Focused package tests pass on the changed tree.
