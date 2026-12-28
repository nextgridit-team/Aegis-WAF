---
category: Changed
title: Refusals carry stable codes and simulation results report coverage and withheld receipts
---

- **Refusals say what to fix.** The simulate tool, policy save and policy edit endpoints, the guarded-mutation save handlers for rules, rule feeds, applications, address objects and groups, application access, declarations, temporary blocks, emergency rules, protection settings and rate state, and the OpenAPI contract import now return a stable `code` beside the sentence, the offending `field`, the value `received`, the `limit` or allowed values and a `hint`, with every problem of a request listed in `problems`; unknown MCP tool arguments say when a field belongs inside `input`, and a scoped-exception rule outside the selected signature set names the rule, the exception and the set, including the detection-pack switch when that is the cause.
- **Withheld receipts explain themselves.** A simulation without a receipt carries `receipt_withheld` with code `no_evaluable_evidence` or `failed_tests` and the `failed_test_indexes`, and omits `expires_at` from the answer.
- **Simulation coverage is plain.** Results report `judged_requests`, `judged_share` and `unknown_reasons`, and warn when more than half the sampled requests were unknown and no test payloads were sent.
- **Documentation and skill.** The refusal codes and fields are documented in the management contract and the bundled operator skill describes the new refusal and simulation result fields.
