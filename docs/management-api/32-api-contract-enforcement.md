## API contract enforcement

An imported API contract validates requests in Observe by default.
Optional enforcement is per application and opt-in: each violation class can stay observed or block, and endpoint-scoped exceptions can keep selected method/path/rule combinations observed or enforce them when the application class is observed.
No stored row exists for an application until its first save, so existing applications behave exactly as before.

| Operation | MCP scope | Input / result |
| --- | --- | --- |
| `GET /api/sites/{id}/api-contract/enforcement` | read | `{site_id,revision,schema_violations,undeclared_endpoints,exceptions}`; defaults `observe`/`observe`/`[]` at revision 0 |
| `PUT /api/sites/{id}/api-contract/enforcement` | configuration | full settings plus the current `revision`; replaces the settings and bumps the revision |

`schema_violations` and `undeclared_endpoints` are `observe` (default) or `block`.
An `undeclared_endpoint` violation follows `undeclared_endpoints`; every schema mismatch and every anomaly (unsupported keyword or bound limit, fail closed) follows `schema_violations`.
When enforcement can block, a request path that is not already in canonical form (RFC 3986 dot segments removed and duplicate slashes merged) is refused fail-closed as an `anomaly` on `path`, regardless of class switches or exceptions; an observe-only application keeps the path as sent.
When a class blocks, a matching violation is refused with HTTP 403 and error `api_contract_violation`; the request is not forwarded to the upstream.
The access row stays: it carries `blocked: true`, the `api_contract_violation` signal, the `api_contract_blocked` signal, `api_contract_anomaly` where applicable, and the recorded `api_contract_violations` list; the observed-traffic inventory counts the request.
Skipped traffic keeps the Observe skip rules: gateway-answered, bot and trap endpoints, temporary or network blocks, WAF bypass and already-blocked requests are not contract-validated.

`exceptions` is an array of at most 64 endpoint-scoped entries, each:

- `method` — an HTTP method token (1–32 characters, upper-cased) or `*` for any method.
- `path` or `path_prefix` — exactly one: `path` matches the endpoint identity exactly (a declared path template such as `/users/{userId}` or a bounded observed path such as `/internal/keys`); `path_prefix` matches an identity prefix. Both start with `/` and fit 1024 bytes without control bytes.
- `rules` — optional list of at most 32 violation rule names; an empty or omitted list covers every rule at that endpoint.
- `action` — `observe` (default, exempts the endpoint from blocking) or `block` (enforces those rules at that endpoint even when the application class is `observe`). When matching entries disagree, `observe` wins.

Exceptions are canonicalized (sorted and deduplicated) and stored with the settings.
`PUT` requires the current `revision` and returns 409 when it differs, 400 for an unknown mode, action, malformed method, path or rule, and 404 for an unknown application.
Every save bumps the configuration version, so replicas refresh their snapshot, and is audited as `api_contract.enforcement_updated`.
Through MCP the update is simulation-gated and receipt-bound: the receipt's dependency includes the application's contract and enforcement settings.

A blocking violation is answered after the method-policy and trap checks and before managed signature inspection; the request is not forwarded to the upstream.
`POST /api/request-explanations` and simulation test payloads report the layer as `api_contract` (`block` with status 403, or `observe` when exempted); a recorded request under enforcement reports that layer unknown because the full request body is not retained, and simulation sample metadata counts such applications as uncaptured facts.
See [API contract validation](../api-contract.md#enforcement) for the full behavior and limits.
