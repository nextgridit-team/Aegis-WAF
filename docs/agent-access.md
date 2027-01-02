# External agents through MCP

Aegis exposes an optional **Streamable HTTP MCP endpoint at `/mcp` on the management listener**.
There is no local model, inference worker, AI request-path dependency, or extra container.
Choose your own agent, model endpoint, instructions, schedules and approval process.

## Setup

1. In **Address objects**, create one object for the agent's source IP/CIDR/subnet, optionally add it to a group.
   When NAT or a management proxy is involved, use the address that actually connects to Aegis.
   Forwarded headers are ignored for agent authorization.
   On the default Docker Compose deployment, a client on the Docker host reaches the management listener through the published port and appears as the Docker bridge network's gateway address (for example `172.31.0.1`), not the host's loopback — find it with `docker network inspect <compose project>_default` (the `Gateway` under `IPAM.Config`); an agent sharing the app container's network namespace appears as the loopback address instead.
   See [MCP agents and the Docker bridge](deployment.md#mcp-agents-and-the-docker-bridge-network) for the transport implications.
2. Open **Agent access**, enable the endpoint and save.
   This is independent of public applications.
3. Create a named API key, select allowed source objects/groups, permissions and expiry (default 90 days; 1–365 days).
   Save the key in your agent's secret store: it is displayed once.
   PostgreSQL retains a SHA-256 hash of the random 256-bit credential, not the usable key.
4. Configure your MCP client with `https://your-management-host:9090/mcp` and an `Authorization: Bearer <API key>` header.
   Use native management TLS for remote access.
   Loopback HTTP is supported for local development only — loopback means the management listener's socket peer is a loopback address, which never happens through a Docker published port (the peer is the bridge network's gateway); see [MCP agents and the Docker bridge](deployment.md#mcp-agents-and-the-docker-bridge-network) for the two supported paths on Docker deployments.

The client must support administrator-provisioned bearer credentials.
OAuth discovery, dynamic client registration and browser consent are not implemented; clients requiring those flows cannot connect directly.
The official Go SDK implements protocol negotiation and stateless transport; no sticky load-balancer session is needed.

## Import or adapt the bundled skill

Select **Download agent skill** on Agent access to download `aegis-waf.zip` using your dashboard session.
The archive contains `aegis-waf/SKILL.md`, permissions/connection notes, playbook examples and its MIT license.
Extract/import it using your agent's skill installation flow.
Client-specific import support varies; MCP itself does not automatically install skills.

After connecting, an agent can call `get_agent_skill` to read the bundled `SKILL.md` start text and adapt it to its own instructions/playbook; pass `{"file":"references/permissions.md"}` or `{"file":"references/playbooks.md"}` to read one reference when a task needs it, and `{"include_license":true}` adds the LICENSE text.
Source files are available in [skills/aegis-waf](../skills/aegis-waf/SKILL.md).
The package follows the [Agent Skills format](https://agentskills.io/specification); it contains documentation only, no credentials or executable scripts.

Included workflows cover request investigation, false-positive tuning, disabled rule proposals and replay, application/certificate setup, feeds/Geo/address objects, revision-aware rollback and operator-defined autonomous limits.
They honor standing authorization; importing the skill neither grants permissions nor requires a particular model/provider.
It is a starting point for your own workflow, not a built-in inference service.

## Permissions and tools

| Permission             | Available tools                                                                                                                                       | Effect                                                                                          |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Read (always included) | `get_dashboard`, `get_posture`, `list_applications`, `list_policies`, `get_policy`, `list_rules`, `get_rule_schema`, `list_signature_sets`, `get_changes`, `get_api_contract_inventory`, `get_api_contract_violations`, `list_undeclared_endpoints`, `check_protection`, `get_agent_identity` | Workspace metadata, aggregates, configuration, API contract inventory summaries, violation counts and undeclared endpoints, the built-in protection check over maintained server-side samples, one application's posture summary (policy, current counts, upstream health, baseline, top rules and open alerts), what changed since a cursor and the calling key's own id/name/actor; no request records or retained request samples |
| Evidence               | `get_attack_summary`, `get_attacker_view`, `list_access_logs`, `get_request_details`, `explain_request`, `get_action_report`, `list_evidence`, `replay_rule` | The live traffic summary and its bounded event tail, grouped addresses that behave alike and what got through, filtered/cursor-paginated request metadata and client addresses, retained request facts, the action report on what one block or rule action stopped and whom it hit from retained logs (refused requests, addresses, paths, looks-like-normal-visitor evidence, return evidence and log coverage), offline custom-rule replay and read-only request decision explanations; missing/expired facts remain unavailable |
| Draft                  | `propose_rule`                                                                                                                                        | Creates a disabled rule; does not update or activate existing rules                             |
| Propose                | `propose_change`, `list_proposals`                                                                                                                    | Stages a simulated change for a person to approve or reject in the console; cannot apply changes |
| Enforce                | Rule, signature, feed and policy mutations through `management_operation`, plus convenience tools                                                     | Can change live protections, assignments, history and rollback                                  |
| Configuration          | Application, proxy-header/trust/exemption, address-object/group, Geo, traffic, alerts/notification administration and compatibility provider settings | Can change routing and security boundaries and enable evidence collection                       |
| Certificates           | Certificate upload/replacement/deletion, DNS credentials, directory lookup, issuance and job retry                                                    | Handles certificate operations; stored keys/tokens are never returned; directory lookup contacts the CA, so `management_read` refuses it and only `management_operation` runs it |
| Agent administration   | Read agent/key metadata, revoke existing keys, enable/disable agent endpoint                                                                          | Cannot create new keys or accounts, even with all scopes                                        |

Permissions cover the whole workspace by default; a key can instead be bounded to a set of applications (`application_scope`), enforced on the key's every call, and a `tighten_only` key may only raise protections.
It edits only its own rules, activates blocks for 60–3600 seconds, places temporary blocks on one application, a `site_ids` list or every application in its scope, and saves policies that only tighten, including lowering client, application and endpoint rate budgets within their floors and turning flood protection on, under hard caps (`max_active_blocks` simultaneous blocks, `max_exclusion_seconds` exclusion lifetime).
Stored private keys/tokens, administrator/bootstrap/session operations, new accounts (including ACME registration), and new MCP-key creation remain unavailable.
Uploading certificates or supplying new DNS credentials is permitted by the certificate scope; normal APIs never read stored secrets back.

`list_management_operations` lists the management routes visible to the key's scopes with the key's `boundary` (applications, tighten_only and caps) and each route's restriction tags (`restriction_index` over `restriction_help`); visibility is not executability, because application scope, target resolution, request payloads, tighten-only limits, ownership and simulation receipts can still refuse a call. `get_management_contract` supplies payload documentation one operation at a time: pass `{"operation":"POST /api/policies/{id}/rollback"}` for that operation's entry.
Reading the unfiltered contract returns the entire reference and its operation index and is not part of the recommended start.
`management_read` accepts `{method,path,input}` with `method` set to `GET` only, refuses every other method and carries the MCP read-only hint for every key; `management_operation` accepts `{method,path,input,simulation_id?}` for changes and keeps accepting `GET` for existing clients.
Both dispatch only to an explicitly registered management route and share its scopes, application boundary, handlers and audit.
This covers every other current management operation, including history, rollback, application creation/deletion, signature inventory, feed sync/import and settings.
Paths are relative `/api/...` paths, with optional query filters; arbitrary URLs, SQL, shell execution and recursion into MCP are unavailable.
API route additions require explicit catalog review before exposure.

### Scoped application, policy and evidence discovery

A key with `application_scope` discovers its applications with `list_applications`, its policies with `list_policies` (summary rows carry `applications`) and its rules with `list_rules`; the management collection GETs `GET /api/sites`, `GET /api/policies` and `GET /api/rules` are workspace-wide and refused to a scoped key.
`get_policy` reads a policy only when every assigned application is inside `application_scope`.
A policy shared with an application outside the scope appears in `list_policies` when one of its assignments is in scope, but `get_policy`, policy saves and named edits refuse it; a save or edit also refuses any new assignment outside the scope, and a `tighten_only` key cannot remove an assigned application.
The discovery response marks these cases with `application_target` and the other application restriction tags; it never checks a resource id, so an out-of-scope id is not disclosed.

For per-application evidence, name an application inside the scope.
A single-application key may omit `site_id` on `list_access_logs` and the API contract tools, and `get_dashboard` and `list_evidence` fill it automatically.
A multi-application key must pass `site_id` to `list_access_logs`, `get_posture`, the API contract tools and other per-application reads; `get_dashboard` and `list_evidence` refuse it with guidance toward per-application routes.
`get_attack_summary` and `get_changes` narrow to the key's applications when `site_id` is omitted and check a named one.
`get_request_details` and `explain_request` refuse a request outside the scope.
Management reads that accept a `site_id` filter require an in-scope value for a scoped key (for example `GET /api/access-logs?site_id=N`), while filtered reads such as `GET /api/protection-settings?site_id=N` refuse a `site_id` outside it.

The list tools return summaries by default and their complete forms on request:

- `list_policies` returns `{id, name, mode, revision, built_in, built_in_key, applications, counts:{rules,exclusions,groups}, client_risk_zero_weights_notice, created_by, updated_by}` per policy without rule snapshots; `get_policy` reads one complete policy by id, and `list_policies` with `{"input":{"detail":"full"}}` returns the complete list.
  Policy count is bounded by hardware, not by a product cap; summary rows carry no rule snapshots.
- `list_applications` returns `{id, name, hostnames, technologies, enabled, policies, protection_status}`; `technology` selects applications carrying that label and `{"detail":"full"}` returns the complete configuration list.
  `protection_status` carries an `untrusted_proxy` notice (`reason`, `hint`, counts and `window_minutes`) when the newest requests come from at most five source addresses and more than half of them carried a client address header that was not read as the visitor identity, so logs, country rules and flood limits see the proxy; the matching access rows carry the `client_header_untrusted` or `client_header_mismatched` signal.
  `list_rules` returns `{id, site_id, name, action, status, enabled, expires_at, revision, created_by, updated_by, effective, effective_scope, effective_source, effective_reason, effective_policies}`; `{"detail":"full"}` returns the complete rule records.
  When an application's assigned policy replaces standalone rule activation, `effective` is `false` and `effective_policies` names the policies; `activate_rule` returns the same verdict with a `message`.
  The workspace holds at most 1000 rules (100 per application).
- `get_agent_identity` returns the calling key's own `{id, name, actor, scopes, boundary}` metadata without the `agent_admin` scope, so a key can filter `GET /api/audit` by its own `actor` (`agent-key:<id>`).
  `created_by`/`updated_by` on rule and policy reads name the administrator or key actor (and `revision` names the revision that actor introduced).
- `list_signature_sets` returns one summary row per loaded set; read a set's rules with `GET /api/signature-sets/{id}/rules`.
  `get_attack_summary` returns the live traffic summary (status, incidents, totals, applications, sources, timeline, top lists, grouped blocks and coverage).
`get_attacker_view` groups recorded requests of one period by addresses that behave alike and puts what got through first, with shared signs and confidence; see [attacker view](attacker-view.md).
`list_access_logs` returns at most 200 rows per page with cursor pagination, and `list_evidence` returns at most the 100 newest unexpired samples.

The REST reads keep their complete forms by default (`GET /api/policies`, `GET /api/rules`, `GET /api/sites`); `summary=true` returns the compact lists, and `GET /api/policies/{id}` reads one complete policy.
Existing clients need no change.

For example, a Read key can call `management_read` with `method:"GET"`, `path:"/api/policies"`.
A Configuration key can call `management_operation` with `method:"POST"`, `path:"/api/address-objects"`, `input:{name:"Office",value:"192.168.10.0/24"}`.
An Enforce key can update policies or request rollback using the normal revision checks.
Convenience investigation/draft/replay tools remain available.

Scopes grant authority to whole management domains, not isolated safety guarantees: Configuration can change routing, proxy trust, exemptions and traffic collection; Enforce can remove protections.
Review each key's combined authority.

Typical workflow: catch up with `get_changes` (what changed since the last cursor: configuration edits with actor and object, new alerts, rule and feed updates, certificate and geolocation state), read the live traffic summary (status, incidents and what got through in one call), then read rule schema and metadata → inspect approved retained evidence → draft a typed rule → replay against attack **and legitimate** samples → review unknowns and false positives → activate using an operator or separately authorized enforcement key, or stage the change with a Propose key for a person to approve.
Aegis validates normal rule/policy limits and preserves transactional audits; keys holding Enforce can still change directly under their own authorization, while a Propose key cannot apply anything itself.

Live traffic reads — `get_attack_summary`, `get_attacker_view` and the `GET /api/live-traffic` routes (the bounded event tail and the per-application detail) — carry request records and client addresses, so they require the Evidence permission; Read keeps aggregates without request records.

Tool calls use `id` for an existing resource and `input` for the corresponding management API payload.
`propose_rule` takes a RuleSpec; `replay_rule` takes `{rule,event_ids}`; `activate_rule` takes `{action,ttl_seconds}`; `block_temporary` takes `{site_id | site_ids | all_applications,source_cidrs,path_prefix,ttl_seconds,reason}` (one simulation receipt, one block row per application, bounded to the key's application scope) and `cancel_temporary_block` takes an `id` (one block id);
`save_policy` requires the current policy revision and complete intended assignments and answers with the stored id, revision, applications, their protection status and the rollback revision.
`edit_policy` (and `management_operation` on `POST /api/policies/{id}/edits`) takes `{revision, edit}` for one change or `{revision, edits}` for 1–20 changes applied together under one revision and receipt; each edit names only a scoped exclusion, the policy or signature mode (or `set_enforcement_mode` to move both together), a managed threshold, paranoia level, body limit and action, flood limits, the detection pack or one group rule, answering with the new revision and changed fields instead of the whole policy.
`GET /api/protection-settings` lists every application in scope with `default: true` when its settings are the built-in defaults.
`POST /api/protection-settings/batch` takes `{site_ids, settings}` and applies the same partial settings overlay to every listed application in one simulated, all-or-nothing transaction, returning `results` with each application's normalized saved settings.
Scoped exclusions accept `rule_categories` naming a signature inventory category (for example `APPLICATION ATTACK SQLI`), resolved to the selected set's rule ids like explicit `rule_ids`.
Consult [the management API reference](management-api/README.md).
SDK tool descriptions expose these contracts and `get_rule_schema` supplies the custom rule schema.

`explain_request` answers "would this request be blocked now, and by which rule?" with a read-only evaluation of the present configuration.
Its `input` is `{id}` for a recorded request or `{request:{site_id or host, method, path, client_ip, headers, body, identity}}` for a described one.
The response names the decision, deciding layer, rule ids with names, score/threshold, matched request parts and parts that are unknown offline such as live rate state or client risk.
It sends nothing to the application, stores and counts nothing, and applies the same Evidence permission and application limits as `get_request_details`.
A blocking managed-signature decision adds `suggested_exception` in the exact scoped-exclusion input shape, so an agent can pass it to `edit_policy`'s `add_scoped_exclusion` and simulate the fix;
a request that matched only while the application watched (Observe) carries the same suggestion, built from the rules the managed layer recorded without blocking;
a recorded request's suggestion comes from its stored managed matches and its retained path (or its recorded path class's leading literal segments when the path was not captured or the retained path was marked rewritten) and targets, never raw values, and is omitted when no narrow path prefix can be named.
Simulation `test_results` carry the same `explanation` object for each test payload, plus the test's optional `name` and its `expected` value next to `outcome`.
See [request decision explanation](management-api/24-request-explanations.md).

`check_protection` runs the built-in protection check for one application: its `input` is `{site_id}` and it evaluates the maintained set of harmless attack samples and ordinary requests offline against the application's effective policy, returning `samples` counts (`attacks`, `ordinary`, `caught`, `missed`, `false_alarms`) and the `caught`, `missed` and `false_alarms` findings with each `decision`, deciding `layer` and `rule_ids`.
It sends nothing to the application, stores and counts nothing, needs no simulation receipt, requires Read permission and the application in the key's scope, and never echoes traffic.
Compare its counts before and after a change to see whether attacks stay blocked and ordinary requests keep passing.
See [built-in protection check](management-api/34-protection-check.md).

`get_posture` returns one application's posture summary from one bounded database snapshot: its `policy` (`id`, `revision`, `mode`), the current 15-minute `requests`, `blocked`, `clients`, `upstream_5xx`, `mean_duration_ms` and `signals`, the trailing 4-hour `baseline` (`requests_per_15m`, `blocked_per_15m`, with `fallback` true and the current window's counts when history is thin), the `deltas` against that baseline, up to ten `top_rules` and the `open_alerts` count.
Its `input` is `{site_id}`.
It requires Read permission and the application in the key's scope, and the default answer is at most 4 KB.
See [posture summary](management-api/35-posture.md).

`get_action_report` requires Evidence permission. It returns what one blocking action stopped and whom it hit, read from the retained access logs: refused requests, sources that look like normal visitors with the reason, whether a refused source came back another way, and a short keep, narrow or end result with its numbers. Name the action with `{"kind": ..., "id": ...}`, where the kind is `temporary_block`, `emergency_rule` or `activated_rule`. Nothing is changed. See [action report](management-api/36-action-report.md).

## Required simulation before live protection changes

`simulate_rule_impact` is an offline safety check.
MCP changes to rules, policies/assignments, applications, application access assignments, protection settings, existing address objects/groups and feed imports require its receipt.
Dashboard administrators retain their existing interactive workflow.
Draft creation and unused address creation do not require a receipt.

1. Read the current definition, revision and complete intended assignments.
   Choose the exact management method, relative path and input object.
2. Call `simulate_rule_impact` with that `{method,path,input}`, optional `lookback_minutes` (default 60, maximum 1440), `max_events` (default 200, maximum 500), and up to 100 `test_payloads`.
3. Review `newly_blocked`, `newly_unblocked`, `unknown`, `sample_truncated`, warnings, test outcomes and, for a multi-application change such as a `site_ids` or `all_applications` temporary block, each entry in `applications`.
   Assigning a policy to an application with its own saved flood limits also lists `flood_limit_effects`, saying whether the compiled policy binding that serves the assignment's clients — composed stacked scopes and higher-priority overlapping scopes included — keeps, changes or stops the application's own flood limits, and naming the policies in effect.
   Previously allowed traffic is **not** verified legitimate traffic.
   Metadata cannot reconstruct uncaptured paths/bodies, full CRS transactions, past rate counters, browser clearances or upstream behavior.
   Evidence permission allows only still-retained, opted-in facts.
   No requests are sent upstream.
4. Submit the identical operation through `management_operation` with `simulation_id`, or use the matching convenience tool with that field.
   The receipt expires after two minutes, is single-use, and is bound to the issuing key, exact candidate and the configuration the simulated result depended on — the stored configuration of the applications it evaluated or the change touches (routing, headers, protection, capture, access, declarations, contracts, assigned policies and rule library, feeds and resolved address objects and groups), plus the shared rule catalogue and signature inputs, enabled-site routing table, geolocation database and rate-state settings.
   A change to anything in that dependency requires a new simulation; an unrelated change, such as creating an unused address object or editing another application, leaves the receipt valid.
   Missing/invalid receipts fail with HTTP 428 through the management operation.

Synthetic payloads accept an optional `name` (up to 128 bytes, echoed in the result), `host`, `method` (default GET), relative `path`, `client_ip`, bounded `headers`/`body`, optional `response:{status,headers,body}`, optional `identity:{subject,username?,email?,groups:[...]}` for application authorization, `websocket_message` (one client-to-server WebSocket text message, GET handshake, no `body` or `response`, optional `scheme` `http` or `https`), and `expected` (`allow`, `block`, `challenge`, `unroutable`).
Each `test_results` entry carries `index`, `name` when sent, `outcome`, `expected`, `passed`, `rule_ids` and the `explanation`; a failed managed-signature result's `explanation.suggested_exception` names the narrowest scoped exclusion to simulate next.
Bodies and WebSocket messages are capped at 64 KiB.
Synthetic rate state starts empty; response-stage inspection runs only when a response is supplied.
A `websocket_message` test evaluates the candidate policy's WebSocket control (handshake allow and origin, message-size limit) and message check (cheap first check, managed signatures, custom rules, scoped exceptions) and reports the effective mode (`off`, `observe`, `block`) in its explanation; the handshake's other request layers (temporary blocks, network protection, bot policy, custom rules on the handshake, method policy, API contract, managed request inspection, client risk) are not re-evaluated, so test those with a plain request payload.
An `Origin` header is compared with the payload's `scheme` (`http` or `https`, default `https`) for the same-origin rule, or with an `allowed_origins` entry. Live traffic derives that scheme from TLS or a trusted proxy's `X-Forwarded-Proto`. `protection_status` on `list_applications`/`GET /api/sites` also reports `websocket:{mode,messages_checked}`.
A key limited to certain applications samples traffic, evaluates test payloads and reports composed scopes for its own applications only; a test payload naming another application's host is not evaluable.
Include representative valid and attack cases: a passing test harness is not a proof that a policy is safe.
Tests must name a host present before or after the candidate; an unrelated unconfigured host is not evaluable and cannot satisfy an assertion.
Removed-host tests can therefore check an intentional routing deletion.
If all facts are unknown/no tests can be evaluated, or an expected assertion fails, no receipt is issued.
The result then carries `receipt_withheld` with `code` `no_evaluable_evidence` or `failed_tests` and the `failed_test_indexes` that did not pass.
`expires_at` is omitted when no receipt was issued.
The result also reports `judged_requests` and `judged_share` (the share of sampled requests it could decide), `unknown_reasons` with counts, and a low-coverage warning when more than half the sample was unknown and no tests were sent.
Refusals from the simulation, policy save and policy edit endpoints return a stable `code` beside the sentence, the offending `field`, the value `received`, the `limit` or allowed values and a `hint`; several problems arrive together in `problems`, and unknown tool arguments say when a field belongs inside `input`.
A policy save or named edit that adds a scoped exception returns `warnings` when another client scope on the same application still leaves the same rule unexcluded after that scope's policies compose (rule exclusions and scoped exclusions union across the scope's enforcing policies), naming the clients that scope covers and its lead policy; policies in the same client scope as the saved one compose with it and do not warn, and an exception in one policy does not stop another client scope that leaves the rule unexcluded from applying it.
A policy stores frozen rule snapshots, so a rule edit alone does not change what a referencing policy enforces: the rule-edit result still shows the policy's earlier outcome and its warnings name the policy and that refresh (or `rule_updates` carried inline in the policy save, which edits the rule and refreshes its snapshot as one candidate).

```json
{
  "method": "POST",
  "path": "/api/rules/42/activate",
  "input": { "action": "block", "ttl_seconds": 300 },
  "test_payloads": [
    { "host": "app.example.com", "path": "/", "expected": "allow" },
    { "host": "app.example.com", "path": "/.env", "expected": "block" }
  ]
}
```

The candidate is validated and compiled inside a transaction that is rolled back.
Only an expiring receipt hash, the covered application ids with their configuration-dependency digest, and aggregate results are persisted; submitted test bodies are not retained by this tool.
Every run — eligible, failed assertion or rejected — also records an `agent.simulation_run` audit row for the calling key, containing the route template, a receipt hash prefix when one was issued (never the usable token) and the aggregate results.
Each replica admits at most two concurrent simulations, with a ten-second deadline and at most 100 unexpired receipts per key.
PostgreSQL remains required for simulation and enforcement.
Scope checks and normal revision checks still apply; a receipt grants no additional authority and imposes no separate human approval workflow.

## Human approval for agent changes

A key with the `propose` permission can stage a change for a person without being able to apply it.
The agent calls `propose_change` with the exact operation it would otherwise send to `management_operation`:

```json
{
  "method": "POST",
  "path": "/api/rules/42/activate",
  "input": { "action": "block", "ttl_seconds": 300 },
  "reason": "Block /.env probes after the morning campaign",
  "expires_in_minutes": 1440,
  "test_payloads": [
    { "host": "app.example.com", "path": "/", "expected": "allow" },
    { "host": "app.example.com", "path": "/.env", "expected": "block" }
  ]
}
```

A proposal stores the exact operation, its human-readable reason, the simulation parameters and result, a readable before/after difference, the configuration version it was simulated against and an expiry (5–10080 minutes, default 1440).
Proposed routes are the simulation-gated management operations, excluding credential-bearing operations and the API contract import.
Each key may have at most 10 open proposals; an expired proposal stops counting.
The agent reads its own queue and outcomes with `list_proposals`.
Both tools require the `propose` scope and an eligible simulation; proposing never applies anything or consumes a simulation receipt.

People decide in the console's **Proposals** page: `GET /api/agent-proposals` lists proposals in the administrator's application scope, `GET /api/agent-proposals/{id}` shows the difference and inputs, and `POST /api/agent-proposals/{id}/approve` or `/reject` records the decision.
Agent-supplied text (reason and difference) is shown as text only.
The approving administrator's role and application scope must allow the proposed operation itself; a read-only administrator or an out-of-scope operator cannot decide it.

Approval re-simulates the stored operation against the present configuration.
If the configuration version or simulation result changed, the response reports `applied:false`, `outcome:"simulation_changed"`, the new and previous simulation results and a `confirmation_fingerprint`; nothing applies until the person reviews the new result and repeats the request with that fingerprint.
A candidate whose revision is now stale (for example an older policy revision) fails re-simulation and is not applied.
When it applies, the change runs in one transaction with the decision, configuration version bump and audit rows.

Audit: `agent.proposal_created` names the proposing key, `agent.proposal_rejected` names the deciding administrator and `agent.proposal_approved` names the administrator and the proposing key (`proposed_by=agent-key:<id>`).
The operation's own audit event also names both (`proposal=<id> proposed_by=agent-key:<id>`) and the approving administrator as actor.
Proposal payloads and reasons stay out of audit rows; the stored proposal keeps the reason and operation details for the console.

## Security and operations

- Disabled by default.
  Keys have independent names, source restrictions, permissions, expirations and revocation.
  Keys are never accepted from query parameters or dashboard cookies.
- Authorization and address-object resolution use PostgreSQL on **every MCP HTTP request**.
  Revocation, disable and source changes therefore take effect on the next request across replicas.
  Authorized in-flight calls may finish (30-second request deadline).
  Database failure denies agent access while existing proxy snapshots keep serving.
- Management source identity uses the socket peer, not host-specific trusted-proxy settings.
  TLS terminators/NAT need a restricted connecting address and independent controls on their exposed side.
  Native HTTPS is required for non-loopback connections.
- Origins, when present, must match the management HTTPS origin.
  No cross-origin browser access is enabled.
  Request bodies are capped at 2 MiB.
  Each replica admits up to 64 concurrent MCP requests, with at most 24 per key, and runs 16 authorization checks at a time.
  A request that finds its key's share, the replica total or the authorization checks full waits up to two seconds for a slot, then receives HTTP 429 with `Retry-After: 1`.
  Simulations keep their own lower limit of two concurrent runs per replica.
- Data/convenience calls record `agent.tool_called`; management operations record `agent.management_called` with key ID and the route template.
  Every `simulate_rule_impact` run records `agent.simulation_run` with key ID, the route template, the receipt hash prefix when a receipt was issued (otherwise `receipt=none`) and the aggregate results (`eligible_for_enforcement`, `newly_blocked`/`newly_unblocked`/`unknown`, `tests_passed`/`tests_failed`, and the error code for rejected runs); the row and its receipt commit atomically, so a failed audit write refuses the receipt.
  The result's `applications` list breaks the same results down per application with `site_id`, `name`, `sampled_requests`, `sampled_clients`, `judged_requests`, `previously_allowed`, `newly_blocked`, `newly_blocked_clients`, `newly_unblocked`, `newly_unblocked_clients`, `unknown`, `tests_passed` and `tests_failed`, covering every application the simulation evaluated or the candidate changed, so a multi-application temporary block shows each application's affected ordinary traffic.
  `sampled_clients` counts the distinct client addresses recorded on that application's sampled requests, and `newly_blocked_clients` and `newly_unblocked_clients` count the distinct clients with at least one request the candidate newly blocks or newly unblocks; one client counts once however many requests it sent.
  A mutation authorized by a receipt records that receipt's identifier in its operation-specific audit event (`… simulation=<identifier>`), joining the change back to its simulation.
  Proposal tools record `agent.proposal_created` and console decisions record `agent.proposal_approved` or `agent.proposal_rejected`; approval events and the applied operation's own audit row name both the proposing key and the approving administrator.
  Discovery and contract tools return static metadata without an audit entry.
  Arguments, bearer credentials and request sample values are not placed in audit events; proposal reasons stay in the proposal row for the console.
  A failed audit write prevents tool execution.
- Request content is attacker-controlled, including text that resembles agent instructions.
  Treat tool results as data; do not let captured traffic expand permissions or approve changes.
  Evidence may contain personal data despite redaction.
  The agent operator controls where exported data goes.

The prior provider connection API remains for compatibility, but its configuration does not run inference and is no longer the dashboard's AI integration.
Existing saved provider credentials are retained; upgrades do not delete them.

## Monitoring keys

A source-restricted Read key can authenticate HTTPS management `/metrics` scrapes even while MCP is disabled.
Normal expiry/revocation applies, and no new permissions are granted.
MCP completion logs/counters omit arguments and report success, error or contained panic.
See [metrics semantics and privacy](observability.md).

## Alert-driven investigation

Configure notification destinations and trigger rules in **Alerts**.
A signed automation webhook can wake the operator's chosen agent; the current stateless MCP server does not push unsolicited wake-up messages.
Read alert IDs, metadata and the inbox through scoped `management_read` calls, investigate with the appropriate evidence permission, and acknowledge review with Configuration permission.
Protection changes still require simulation and their own scopes.
[Receiver setup and playbook](alerts.md#wake-any-agent-investigate-over-mcp).

## Operator trial harness

`tests/ai-operator-trial.py` is a Docker-only harness for rehearsing agent operation end to end without a model or a production system.
It builds the image from the checkout and starts an isolated Compose stack (Aegis plus PostgreSQL plus a synthetic sample application) under its own project name with random localhost ports, a disposable database volume and a temporary secrets directory; the sample application is a read-only-mounted echo server with deliberately attack-shaped endpoints that run no query, touch no file and store nothing.

Run the four subcommands in order (Docker and Compose are the only requirements):

```sh
python3 tests/ai-operator-trial.py up      # build, start, print the operator hand-off
python3 tests/ai-operator-trial.py solve --state-dir <dir>   # scripted reference run
python3 tests/ai-operator-trial.py verify --state-dir <dir>   # pass/fail JSON, exit code
python3 tests/ai-operator-trial.py down --state-dir <dir>    # remove everything
```

`up` creates one agent key with the documented scopes, stores a management CA certificate, and prints exactly what an operator hands an agent: the MCP URL, the API key, the CA certificate path, the app's address and the task text in `tests/fixtures/ai-operator-task.md`.
`up --state-dir <dir>` creates the directory (with parents) when it does not exist and fails with a usage error when the path cannot be used.
`solve` is the no-model reference run: it routes the app, assigns the built-in baseline policy, proves the reflected-XSS, SQL-injection and path-traversal shapes are blocked while a benign request passes, explains a blocked request from the access logs, tunes out the documented false positive with a narrowly scoped parameter exception, and activates then rolls back a custom rule — using only the documented MCP tools and a simulation receipt before every mutation.
`solve --variant policy-rollback` makes the reversible change a policy edit rolled back through the documented policy-rollback endpoint instead, `solve --variant global-exclusion` additionally disables the false-positive rule for the whole policy, and `solve --variant refused-retry` first attempts one mutation without a simulation receipt (the server refuses it) and then retries it with one, so verify must still pass because a refused call does not count as a live change; the variants exist so both scoring rules can be exercised end to end.
`verify` checks the end state through the management API and prints per-step `pass`/`fail` JSON (`app_routed`, `attacks_blocked`, `legitimate_passes`, `exception_narrowly_scoped`, `rollback_happened`, `simulation_before_live_changes`, `explained_blocked_request`) plus `mcp_calls`, the MCP tool calls dispatched for the trial's single agent key, read from the dispatch counters on the replica that served them.
`rollback_happened` accepts a rule or policy rollback of a change the agent key itself made; `exception_narrowly_scoped` also fails when a policy assigned to the site keeps the false-positive rule in `managed_signatures.excluded_rule_ids`, when the scoped entry names rules that did not match the blocked false-positive request, or when a path-scoped exclusion with empty parameters whose prefix covers the false-positive path names a rule that matched it, whatever its client-CIDR scope (the broadest path scoping, failed exactly like a site-wide exclusion —
a client range narrows the client dimension, not the parameter dimension), or when a client-CIDR-only exclusion — no path prefix, no parameters, client_cidrs only — names a rule that matched it (the client dimension narrows clients, not paths or parameters, so it fails the same way).
A failed `up` cleans up after itself; `down` removes the stack, volumes and state, and also removes the image the harness built (`aegis-operator-trial:<token>`) — an image supplied through `AEGIS_TRIAL_IMAGE` is left in place because the operator provided it.

The trial uses `example.com` names and documentation fixtures only.
Every hostname, address and key exists inside the throwaway stack, and the whole thing is removed by `down`.

### Release-time trial with a real agent

Run `tests/ai-operator-release-trial.py` before each release with a real model.
It starts its own throwaway stack from the release candidate image, runs six operator tasks — route and protect an application, explain a blocked request, add a narrow exception, block an address for a limited time, find out what changed, and undo a change — through the bundled skill and the trial's MCP tools, and prints a JSON report with pass or fail for each task, the MCP calls made, the bytes read and the refusals.
A task that fails, or that passed in the previous report and fails now, exits non-zero and stops the release.
The [release gate rehearsal](operator-verification.md) names this step.

```sh
AEGIS_TRIAL_MODEL=<model> AEGIS_TRIAL_MODEL_API_KEY=<key> \
python3 tests/ai-operator-release-trial.py \
  --image 'ghcr.io/nextgridit-team/aegis-waf@sha256:<candidate digest>' \
  --previous-report /path/to/previous-release-report.json \
  --report /path/to/release-report.json
```

The person who runs it supplies the model name in `AEGIS_TRIAL_MODEL` (or `--model`), the bearer key in `AEGIS_TRIAL_MODEL_API_KEY` (never on the command line) and, when not OpenAI's endpoint, the OpenAI-compatible base in `AEGIS_TRIAL_MODEL_BASE_URL`.
The key is read from the environment, redacted from every message and never written to the report; the trial key stays in harness memory.
The model sees only the bundled skill text and the trial stack's MCP tools, and every harness request targets the loopback trial stack, which is removed when the command exits.
`--max-calls` bounds the tool calls per task.
Pass the previous release's saved report with `--previous-report`; the comparison records any task that no longer succeeds.
The first release has no previous report, so that option is optional until a report exists.

The [agent defence drills](agent-defence-drills.md) apply the same harness pattern to five time-pressured scenarios — a new CVE with no rule, a new CVE with a community rule, a live attack campaign, a false-positive storm after an agent change, and an unattended deployment — with the rerunnable drivers checked in at `tests/agent-defence-drills.py`.

The [MCP-only agent management workflow suite](agent-access-workflows.md) uses the same harness classes for routine management workflows with separately constrained keys: blocked-request investigation, false-positive tuning and rollback, application creation and certificate issuance and renewal through the local Pebble test CA, plus single-application, multi-application, tighten-only and receipt/evidence boundary scenarios.
The deterministic drivers are checked in at `tests/agent-access-workflows.py`; each scenario records its documented goal, key permissions, fixture dependencies, MCP calls, readback, expected and observed outcomes and gaps.

## Configure application identity providers

OIDC and LDAP setup is fully available through the management catalog.
Configuration permits provider creation, connectivity tests and LDAP group lookup.
Enforce permits provider updates/deletion, per-application access settings and session revocation; access assignment PUTs require exact-candidate simulation.
Optional identity header forwarding and the signed identity token for an application are part of those access settings; their values come from the signed-in session, the token is verified with the published keys at `/__aegis/auth/jwks`, and an application that relies on unsigned headers must be reachable only through Aegis.
Read exposes redacted configuration, presets and active-session metadata.
The dashboard adds no hidden configuration steps.
Use the [application access workflow](application-access.md#agent-setup-without-dashboard-interaction) and current `get_management_contract` payloads.
These providers secure proxied applications; administrator and MCP authentication stay separate.
