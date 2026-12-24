---
category: Added
title: API contract validation logs request violations in Observe
---

- **Imported API contracts now validate requests in Observe.** An application with an imported OpenAPI 3.0/3.1 document (schema 44) validates path/query/header/cookie parameters, request content type, and JSON or form request body schemas. Each mismatch is logged on the access row in `api_contract_violations` with endpoint, field and rule, plus the `api_contract_violation` signal; responses are never changed. Unsupported schema keywords, external references and validation limits fail closed as an `api_contract_anomaly`. Undeclared method+path requests are recorded as `undeclared_endpoint`. Validation is bounded by body, query, JSON depth/value, schema depth/reference, step and violation counts (see [docs/api-contract.md](docs/api-contract.md)).
- **Snapshot and storage wiring.** Imports bump `config_version` so replicas refresh the compiled validator, and the sealed snapshot cache format carries contracts (format 10). Observed-traffic inventory columns remain a separate follow-up stage on #237.
