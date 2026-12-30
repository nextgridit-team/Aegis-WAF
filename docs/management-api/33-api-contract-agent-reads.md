## API contract agent reads

Compact per-application reads for agents: the inventory summary, the top violations by endpoint and the observed undeclared endpoints.
All three require the read scope and follow the application-scope rules of the other per-application reads: an administrator or agent key limited to some applications sees only those, and another application's read is refused with 403.

- `GET /sites/{id}/api-contract/summary` returns `{site_id, contract:{id,endpoints,actor,created_at}, enforcement:{revision,schema_violations,undeclared_endpoints,exceptions}, declared, declared_seen, declared_unseen, undeclared, requests, last_seen?}`: the current contract's endpoint counts, observed traffic totals and enforcement state without the full endpoint list; 404 when no contract is imported.
- `GET /sites/{id}/api-contract/violations?minutes=&limit=` returns the top endpoints by recorded contract violations in the last `minutes` (1–1440, default 60) as `{site_id, minutes, limit, endpoints:[{endpoint, requests, violations, rules:[{rule, field, count}]}]}`.
  `limit` bounds the endpoints (1–50, default 10), each endpoint keeps at most its 8 highest rule/field counts, and the read is bounded by the requested window and the access-log retention.
  Unknown parameters and out-of-range values are refused with 400; 404 when no contract is imported.
  It requires read because the response holds aggregate counts and schema locations, never request values or client addresses.
- `GET /sites/{id}/api-contract/undeclared?limit=` returns `{site_id, limit, total, endpoints:[{method, path, request_count, first_seen, last_seen}]}` for the retained observed undeclared endpoints, ordered by request count then most recently seen, with `limit` 1–256 (default 50) and `total` counting all retained undeclared rows; 404 when no contract is imported.

The same reads are available as the MCP tools `get_api_contract_inventory`, `get_api_contract_violations` and `list_undeclared_endpoints`; each takes `input.site_id` (filled from the key's single application scope when omitted) and the optional bounds.
Importing a contract (`POST /api/sites/{id}/api-contract`) and changing enforcement (`PUT /api/sites/{id}/api-contract/enforcement`) from MCP use the normal simulation gate: `simulate_rule_impact` first, then the same operation with its single-use `simulation_id`; a missing or stale receipt is refused with 428.
