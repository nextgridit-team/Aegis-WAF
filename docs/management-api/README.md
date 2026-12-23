# Management API — split by area

This directory is the **single source of truth** for the management API reference. The numbered files (`[0-9][0-9]-*.md`, one per area) concatenate, in numeric name order, into the two generated **twins**:

- [`docs/management-api.md`](../management-api.md) — the readable single-page reference (existing links and anchors keep working);
- [`internal/app/agent_management_contract.md`](../../internal/app/agent_management_contract.md) — embedded in the Go binary and served by the `get_management_contract` MCP tool.

Both twins are byte-identical by construction and are **never hand-edited**.

## How to change the management API docs

1. Edit the matching area file below (or add a new numbered file in the right position; the number sets the concatenation order).
2. Regenerate both twins: `make management-api` (or `python3 scripts/generate-management-contract.py --write`).
3. Commit the area file **and** both regenerated twins together.

## The drift check

Continuous integration and `make management-api-check` run `scripts/generate-management-contract.py --check`, which fails naming any twin that no longer matches the area files — so a hand-edited or stale twin cannot merge. The check replaced the old byte-comparison of the two twins: matching the source is a strictly stronger condition.

## Areas

| File | Covers |
| --- | --- |
| `00-overview.md` | Listener conventions, bootstrap/session routes, sites, certificates and ACME, investigation history and exports, saved searches, config export/import |
| `01-administrator-accounts.md` | Administrator accounts, roles, MFA, sessions, password reset, application scoping |
| `02-additional-resources.md` | Pointers to feature guides for policies, signature sets, feeds |
| `03-address-objects-geo-agents.md` | Address objects and groups, Geo endpoints, agent access and keys |
| `04-mcp-simulation-gate.md` | The required offline simulation before MCP protection changes |
| `05-streaming-profiles.md` | Website / API / SSE per-host profiles |
| `06-shared-counters.md` | Redis/Dragonfly shared rate-state settings |
| `07-metrics.md` | Prometheus metrics endpoint |
| `08-alerts.md` | Alerts and notification destinations |
| `09-rule-catalogues.md` | Rule feed sources and sync |
| `10-community-mitigations.md` | Policy-owned community mitigation selection, curated sets and sensitivity |
| `11-upstream-tls.md` | Verified upstream TLS and diagnostics |
| `12-policy-api.md` | Policy methods, stream windows, connection limits, write and rollback payloads |
| `13-log-retention.md` | Traffic-log and audit retention windows |
| `14-application-access.md` | OIDC and LDAP application access |
| `15-application-declarations.md` | Per-application rich-text field declarations |
| `16-mcp-operation-index.md` | The full MCP operation catalog with required scopes |

See [maintaining project documentation](../maintaining-documentation.md) for the documentation standards.
