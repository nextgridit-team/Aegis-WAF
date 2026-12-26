---
category: Security
title: Management write authorization reads each request as its handler does
---

- **Management writes are authorized against the whole request.** The check that runs in front of every management write decodes the request with the handler's own request type and rules, so the target that is authorized and the target that is stored are always the same, however the request names it, including a revision a rollback restores. Requests outside the caller's authority are refused with 403 before any handler runs, on the dashboard path and on the automation path alike.
- **Impact simulations cover the caller's own authority.** `simulate_rule_impact` samples recent traffic, evaluates test payloads and reports composed client stacks inside the caller's authority only; a test payload naming anything outside it is not evaluable and cannot contribute to a receipt.
