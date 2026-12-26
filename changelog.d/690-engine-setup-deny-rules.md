---
category: Security
title: Every deny rule of the bundled engine configuration is enforced
---
- **Engine setup denials are complete.** The gateway now applies every rule the bundled engine configuration rejects a request with, not only a subset: each denial records its rule ID under `managed_signatures.rule_ids` and a short reason, is refused with status 400 in Block, and is forwarded with the same record in Observe.
- **Response-side argument limit.** The response-side argument limit of the engine configuration is applied on both the buffered and the streaming response path: a parsed response whose values past the limit are dropped records the rule ID, the `response_inspection: argument_limit` state and the `response_inspection_argument_limit` signal, and response Block returns 502.
- **Upgrade note.** A test walks the deny-rule IDs of the bundled engine configuration against the enforced list, so an engine upgrade that adds, removes or renames a deny rule fails the build instead of silently changing what is enforced.
