---
category: Added
title: Compact API contract reads for agents
---

- **Compact API contract reads.** `GET /api/sites/{id}/api-contract/summary`, `GET /api/sites/{id}/api-contract/violations` and `GET /api/sites/{id}/api-contract/undeclared` return one application's inventory totals and enforcement state, its top violations by endpoint over a bounded window, and its retained undeclared endpoints. The reads require the read scope, follow the application-scope rules of the other per-application reads, and refuse unknown parameters and out-of-range bounds.
- **Matching MCP tools.** `get_api_contract_inventory`, `get_api_contract_violations` and `list_undeclared_endpoints` expose the same bounded reads with `input.site_id` and the optional window or row limits; the bundled skill and operation index document them.
- **Simulation-gated contract changes.** Importing a contract through MCP and updating enforcement run through the normal simulate-and-change path with single-use receipts and roll back a simulated candidate without applying it, so an MCP contract import now requires a fresh `simulate_rule_impact` receipt like other guarded mutations.
- **Verified.** New focused tests cover the inventory summary, violation aggregation and window bounds, undeclared ordering and totals, parameter validation, administrator and agent-key application scope, the MCP input schemas, and the simulation receipt gate for contract import and enforcement updates.
