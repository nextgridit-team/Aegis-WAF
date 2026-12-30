---
category: Added
title: Simulation reports how a policy assignment changes an application's flood limits
---
- **Policy assignment flood effect.** `simulate_rule_impact` reports `flood_limit_effects` when a candidate assigns a policy to an application that has its own saved flood protection. Each entry names the application, policy and client scope, and gives `effect` `stay`, `change` or `stop_blocking` with the application's own limits and `effective_limits` from the compiled candidate binding that actually serves the assignment's clients (composed where policies stack, or the higher-priority overlapping scope that wins them), `effective_policies` naming its policies when they are not just the assignment, plus the same sentence in `warnings`.
- **Why it happens.** The policy a client's scope selects — composed where several policies stack and the highest-priority overlapping scope for its clients — replaces the application's local flood mode and budgets, while headers, trusted proxies and exemptions stay application settings. The simulation now shows that override before the save, so an agent sees when the application's limits stop blocking or change.
- **Unchanged answers.** Existing simulation fields keep their names and meaning, the receipt rules are unchanged, and applications without saved flood limits or with flood off produce no entry.
