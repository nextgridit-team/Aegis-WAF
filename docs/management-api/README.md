# Management API — split by area

This directory is the **single source of truth** for the management API reference.
The numbered files (`[0-9][0-9]-*.md`, one per area) concatenate, in numeric name order, into the contract served by the `get_management_contract` MCP tool: the Go binary embeds them and joins them at startup, so the served contract is always exactly the area files the binary was built from.
There is no generated single-page copy and nothing to regenerate.

## How to change the management API docs

1. Edit the matching area file below (or add a new numbered file in the right position; the number sets the contract order).
2. Commit the area file.
   There is no second step: no twins are generated, and the served contract follows the area files by construction.

`make management-api-check` (and CI) runs `TestAgentManagementContractMatchesAreaFiles`, which reads the area files from disk and proves the served contract equals them — so a broken concatenation (lost, reordered or duplicated files) cannot merge.

## Areas

| File | Covers |
| --- | --- |
| `00-overview.md` | Listener conventions, bootstrap/session routes, sites, certificates and ACME, investigation history and exports, saved searches, config export/import |
| `01-administrator-accounts.md` | Administrator accounts, roles, MFA, sessions, password reset, application scoping |
| `02-additional-resources.md` | Pointers to feature guides for policies, signature sets, feeds |
| `03-address-objects.md` | Address objects and groups, selection fields |
| `04-geolocation.md` | Geolocation endpoints, regional and overview dashboards |
| `05-agent-access.md` | Agent access, agent keys, change proposal routes, the /mcp transport |
| `06-managed-signatures.md` | Managed-signature options: exclusions, presets, bot challenge, verified crawlers, fingerprinting, HSTS, body limits, decode inspection, prose confirmation and its rule-specific classes, engine capacity, policy stacking |
| `07-agent-scopes.md` | Agent scopes, change proposals and the portable skill bundle |
| `08-dashboards.md` | Dashboard payloads, live traffic, endpoint costs |
| `09-mcp-simulation-gate.md` | The required offline simulation before MCP protection changes |
| `10-streaming-profiles.md` | Website / API / SSE per-host profiles |
| `11-shared-counters.md` | Redis/Dragonfly shared rate-state settings |
| `12-metrics.md` | Metrics |
| `13-alerts.md` | Alert notifications |
| `14-rule-catalogues.md` | Rule catalogues and feeds |
| `15-community-mitigations.md` | Community mitigations |
| `16-upstream-tls.md` | Upstream TLS |
| `17-policy-api.md` | Policies |
| `18-log-retention.md` | Log retention |
| `19-application-access.md` | Application access: OIDC and LDAP |
| `19-application-declarations.md` | Per-application field content type declarations |
| `20-key-rotation.md` | Encryption-key rotation state |
| `21-mcp-operation-index.md` | The MCP operation index |
| `22-canary-credentials.md` | Canary credentials: per-policy minted decoy secrets, harvest trips and alerts |
| `23-restored-applications.md` | Recovery-pending applications restored from a configuration bundle and the waiver route |
| `24-request-explanations.md` | Read-only request decision explanation for a described or recorded request |
| `25-temporary-blocks.md` | Temporary per-application blocks: create, list, cancel, expiry and management-listener isolation |
| `26-change-feed.md` | Change feed: cursor-based "what changed since" over the audit trail and alerts |
| `26-emergency-rules.md` | Emergency rules: attach a scoped native rule per application outside the policy budget, extend, make permanent, cancel, expiry warning and audit |
| `27-ai-provider.md` | Legacy AI provider configuration and model discovery routes |
| `28-declarative-rules.md` | Declarative rule lifecycle, traffic capture settings and replay |
| `29-protection-settings.md` | Application protection settings and one-click protection fixes |
| `30-refusals.md` | Refusal response shape, stable codes, field/limit detail and multi-problem reports |
| `31-cloudflare-edge.md` | Cloudflare edge connection: token test, encrypted storage, application selection, shared blocklist and allowlist with preview, sync, automatic blocks, the emergency Under Attack switch and cleanup |
| `31-suggestions.md` | Attack-stopping suggestions: list, dismiss and done decisions, prepared limit changes and content by type |
| `32-api-contract-enforcement.md` | Optional per-application API contract enforcement, endpoint-scoped exceptions and audit |
| `33-api-contract-agent-reads.md` | Compact per-application API contract reads for agents: inventory summary, top violations by endpoint and undeclared endpoints |
| `34-protection-check.md` | Built-in protection check: maintained attack and ordinary samples evaluated against an application's effective policy |
| `35-posture.md` | Per-application posture summary: policy, current counts and upstream health, 4-hour baseline and deltas, top rules and open alerts |
| `36-action-report.md` | Action report: what a temporary block, emergency rule or activated rule stopped and whom it hit, visitor evidence, return evidence, log coverage and the keep, narrow or end result |
| `36-private-country-refusals.md` | Private-address refusals by a country rule, the shared reason and remedy, and the allow-network action |
| `37-attacker-view.md` | Attacker view: bounded grouping of addresses that behave alike, what got through, signs, confidence and limits |
| `38-attacker-group-actions.md` | Attacker-view group actions: slow down, check the browser and block a group with an end time, preview, exclusions, limits, extend, end and take out an address |
