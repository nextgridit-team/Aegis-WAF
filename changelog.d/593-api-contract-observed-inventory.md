---
category: Added
title: API contract inventory records observed traffic per endpoint
---

- **The endpoint inventory now says what traffic each endpoint sees.** Requests the contract validator inspects are counted per endpoint identity — the method and path template for a declared operation, or the matched template or bounded observed path for an undeclared one — recording first seen, last seen and request count. `GET /api/sites/{id}/api-contract/endpoints` returns the declared endpoints and every observed undeclared endpoint with `declared`, `request_count`, `first_seen` and `last_seen`; a declared endpoint not yet seen reports `request_count: 0` without timestamps. Behaviour for applications without a contract, and responses for validated requests, are unchanged; no enforcement is added in this stage.
- **Statistics survive a contract re-import and are bounded (schema 57).** Counts live in `api_endpoint_traffic` keyed by application, method and path, apart from the wholesale-replaced declared inventory, so re-importing a document keeps the statistics and only reclassifies the stored rows as declared or undeclared. Writes run with the access-log batch off the request path. At most 256 undeclared endpoints are retained per application (the most recently seen win); declared endpoints are bounded by the contract import limit and are never evicted.
- **Application scoping applies.** The inventory read keeps its existing per-application administrator and agent-key scope check, so a key limited to certain applications sees only those.
