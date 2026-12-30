---
category: Added
title: Simulation reports how a policy assignment changes an application's flood limits
---
- **Policy assignment flood effect.** `simulate_rule_impact` reports `flood_limit_effects` when a candidate assigns a policy to an application that has its own saved flood protection. Each entry names the application, policy and client scope, and gives `effect` `stay`, `change` or `stop_blocking` with the application's own limits and the limits the assigned policy produces, plus the same sentence in `warnings`.
- **Why it happens.** An assigned policy replaces the application's local flood mode and budgets for the clients its scope covers, while headers, trusted proxies and exemptions stay application settings. The simulation now shows that override before the save, so an agent sees when the application's limits stop blocking or change.
- **Unchanged answers.** Existing simulation fields keep their names and meaning, the receipt rules are unchanged, and applications without saved flood limits or with flood off produce no entry.
