---
category: Fixed
title: MCP contract returns payload documentation for every documented operation
---

- `get_management_contract` now matches route references in the contract prose instead of literal catalog patterns, so operations written relative to `/api`, grouped by verb (`GET/POST /sites`), with query strings or with differently named placeholders resolve to their documentation section.
- The contract now documents the declarative rule lifecycle (create, replace, activate, disable, rollback, replay), traffic capture settings and events, the compatibility AI provider routes, and application protection settings.
- A catalog operation with only an index row now reports `no payload documentation for this route; see the full contract`; the no-body allowlist is explicit and a catalog-wide test fails for any other undocumented route.
