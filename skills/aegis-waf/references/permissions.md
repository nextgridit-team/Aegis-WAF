# Permissions and connection

An administrator enables **Agent access**, creates a named expiring key, and chooses allowed IP objects/groups. Configure the agent's MCP client with the native management HTTPS URL ending in `/mcp` and `Authorization: Bearer <key>` through the client's secret store. Custom bearer credentials are required; OAuth discovery/browser consent is not implemented. Do not place a real key in this file, tool arguments, example URLs, chat output or a committed MCP config.

| Scope                  | Tools                                                                                                                              | Authority                                                                                                                                                 |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Read (always included) | `get_dashboard`, `list_applications`, `list_policies`, `list_rules`, `get_rule_schema`, `list_signature_sets`                        | Workspace metadata, aggregates and configuration; no request records or client addresses                                                                  |
| Evidence               | `get_attack_summary`, `list_access_logs`, `get_request_details`, `list_evidence`, `replay_rule`                                      | Live traffic summary and its bounded event tail (request records and client addresses), filtered/cursor-paginated request metadata and the bounded export, retained request facts and offline custom-rule replay; missing/expired facts remain unavailable |
| Draft                  | `propose_rule`                                                                                                                       | Creates a disabled rule; does not update or activate existing rules                                                                                       |
| Enforce                | `activate_rule`, `disable_rule`, `save_policy`                                                                                        | Rule, signature, feed and policy mutations through `management_operation` plus these convenience tools; can change live protections, assignments, history and rollback |
| Configuration          | Management routes for applications, routing/headers/proxy trust, exemptions, address objects/groups, Geo, shared rate-state, traffic and alerts/notification administration | Can change routing and security boundaries and enable evidence collection                                                                                |
| Certificates           | Management routes for certificate upload/replacement/deletion, DNS credentials, directory lookup, issuance and job retry             | Handles certificate operations; stored keys/tokens are never returned                                                                                     |
| Agent administration   | Management routes to read agent/key metadata, revoke existing keys and enable/disable the endpoint                                  | Cannot create new keys or accounts, even with all scopes                                                                                                  |

Every key also receives `management_operation`, `list_management_operations`, `get_management_contract`, `get_agent_skill` and `simulate_rule_impact`; these are not scope-gated, and `management_operation` dispatches each route at its own required scope.

Select only the scopes required for the operator's playbook. Permissions cover the whole workspace by default; a key can instead be bounded to a set of applications (`application_scope`), enforced on the key's every call — out-of-scope writes are refused and audited and out-of-scope reads return nothing. A `tighten_only` key may only raise protections: it edits only its own rules, activates blocks for 60–3600 seconds and saves policies that only tighten — under hard caps (`max_active_blocks` simultaneous blocks, `max_exclusion_seconds` exclusion lifetime). Exact permitted routes come from `list_management_operations`; `get_management_contract` describes their bodies — pass an operation pattern to fetch one entry — and ends with an operation index listing every catalog route and its required scope. Convenience tools remain available alongside the general management tool. Full automation can use all scopes, but still cannot create accounts, sessions or new keys.

Connecting IP restrictions use the socket peer and ignore forwarded headers. Behind NAT/proxies this can be the shared egress address; do not modify a proxy host's trust list to try to bypass MCP source checks. PostgreSQL authorizes every MCP HTTP request. Revocation, disabled access or source edits affect the next request; already authorized operations may complete within the request deadline. Database loss denies agent access while existing proxy snapshots continue serving.

Handle failures:

- 401: key absent, expired or revoked. Report the issue; do not repeat the credential or create replacements.
- 403: source, Origin, transport or scope restriction. Request an administrator's change if authorized; never spoof headers to evade it.
- 404: endpoint disabled or resource unavailable. Check discovery/current settings where possible.
- 409: concurrent edit or a referenced resource. Reload and reconcile, or remove intended references before deletion.
- 428: simulation is missing, stale, expired, used or mismatched. Re-simulate the exact operation; never bypass the receipt gate.
- 429/busy: back off and retry within the operator's budget; do not start parallel retry storms.
- 503/database errors: retain the intended change, report failure accurately and retry later if authorized. Do not report a successful mutation without readback.

MCP operation errors are also returned as tool results with `isError=true`; read the error rather than treating a successful transport response as a successful operation. The transport is stateless: a load balancer can route requests to any replica. It permits eight concurrent MCP HTTP requests per replica, with a 30-second deadline; long tasks such as queued Geo sync need later status polling.

Read keys can also authenticate management HTTPS `/metrics` scrapes even when MCP itself is disabled. Source restrictions, expiry and revocation still apply. Metrics contain no request payloads or client-IP labels.

Alert inbox/history reads use Read. Acknowledgement, trigger/destination management and explicit test sends use Configuration; they are independent of protection simulation/version changes. Destination URLs/tokens/signing secrets are never returned by normal reads.

Application identity: Read exposes provider/access/session metadata without usable secrets. Configuration creates providers, tests connections and browses LDAP groups. Enforce edits or deletes providers, assigns application access and revokes sessions. Application access PUT requires simulation with representative synthetic identity groups. OIDC/LDAP application sessions cannot mint administrative credentials.
