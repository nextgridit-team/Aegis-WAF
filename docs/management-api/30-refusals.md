## Refusals

A refused management request keeps its human sentence in `error` and adds machine-readable detail beside it so an agent can act without guessing.
The detail has a stable `code`, the offending `field` as a path into the request payload, the `received` value when it is a scalar the caller sent, and the `limit` or allowed values that apply.
`limit` carries `minimum`, `maximum` and a `unit` such as `bytes`, `minutes` or `rules`; enum refusals carry `allowed` as a list instead.
`hint` says how to fix the problem in one sentence and points at the operation or scope to use, without echoing secrets or request bodies.
When one request breaks more than one check, every problem is listed in `problems` in the same shape, and the top-level fields repeat the first problem.
A decode failure names the offending field without echoing request values.

```json
{
  "error": "use lookback 1–1440 minutes, at most 500 log rows, 100 tests and 1 MiB input: lookback_minutes 2000 is outside 1–1440",
  "code": "out_of_range",
  "field": "lookback_minutes",
  "received": 2000,
  "limit": {"minimum": 1, "maximum": 1440},
  "hint": "set lookback_minutes between 1 and 1440",
  "problems": [
    {"code": "out_of_range", "field": "lookback_minutes", "received": 2000, "limit": {"minimum": 1, "maximum": 1440}, "hint": "set lookback_minutes between 1 and 1440"}
  ]
}
```

An MCP tool error carries the same JSON object as its error text (`isError: true`), so the sentence and the structured fields arrive together; `management_read` and `management_operation` return the management API body unchanged.
An unknown top-level tool argument names the field and, when the field belongs to the tool's `input` object, the hint says it belongs inside `input`.
The management API's refusal body is additive: existing clients that read only `error` keep working.

| Code | Meaning |
| --- | --- |
| `unknown_field` | A JSON object or tool argument carried a key the request does not accept; `allowed` lists the accepted keys. |
| `invalid_type` | A value has the wrong JSON type; `received` names the type found and `hint` names the type expected. |
| `invalid_value` | A value is not one of the accepted values or is malformed; `allowed` lists the accepted values when the set is fixed. |
| `out_of_range` | A number, size or time falls outside its bound; `limit` carries the bound. |
| `too_many` | A list holds more entries than allowed; `limit` carries the maximum and its unit. |
| `too_large` | A body, string or path exceeds its byte bound; `limit` carries the maximum in bytes. |
| `missing_field` | A required field or prerequisite is absent. |
| `duplicate` | A value is repeated where each entry must be unique. |
| `not_found` | A named policy, group, exclusion, application or version does not exist. |
| `conflict` | The request conflicts with stored state, such as a stale `revision` or duplicate group rule. |
| `not_in_set` | A rule id is not carried by the selected signature set; the hint names the set or the detection pack switch that would supply it. |
| `precondition_failed` | A dependency is not ready, such as an unloaded signature set or a missing country database. |
| `permission_denied` | The key's scopes, application scope, tighten-only boundary or key state refuse the operation. |
| `not_permitted` | The operation is outside this key's catalog or needs a scope it lacks. |
| `not_a_guarded_mutation` | The route is a read or draft that needs no simulation receipt. |
| `out_of_scope` | The target application is outside the key's `application_scope`. |
| `tighten_only_refused` | A tighten-only key tried to loosen protection, widen or extend an exclusion, change another key's rule, or change a rule another actor attached as an emergency entry. |
| `cap_exceeded` | A key cap on active blocks or exclusion lifetime was reached. |
| `receipt_required` | A live mutation arrived without `simulation_id`; simulate the exact operation first. |
| `receipt_stale` | The receipt expired, was used, or does not match this key, operation or configuration. |
| `malformed_json` | The body is not well-formed JSON. |
| `candidate_invalid` | A simulated candidate was refused by its handler without a more specific code; the sentence carries the handler's detail. |
| `busy` | The simulation or endpoint is at capacity; retry after the hint's wait. |

Every refusal in the simulate path, the MCP argument layer, policy save and edit, the OpenAPI contract import, and the guarded-mutation save handlers (rules, rule feeds, applications, address objects and groups, application access, declarations, API contract enforcement, temporary blocks, emergency rules, protection settings and rate state) carries one of these codes and the field path it applies to.
The refusal codes are independent of HTTP status: a stale revision answers 409 with `conflict`, a missing receipt answers 428 with `receipt_required`, and an out-of-range field answers 400 with `out_of_range`.
See [the simulation gate](09-mcp-simulation-gate.md) for `receipt_withheld`, which reports why a simulation issued no receipt.
