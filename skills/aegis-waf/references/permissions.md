# Permissions and connection

An administrator enables **Agent access**, creates a named expiring key and chooses allowed IP objects/groups. Point the client at the management HTTPS URL ending in `/mcp` with `Authorization: Bearer <key>` from the client's secret store; custom bearer credentials are required and OAuth is not implemented. Never put a real key in this file, tool arguments, example URLs, chat output or committed MCP config.

| Scope | Tools | Authority |
| --- | --- | --- |
| Read (always included) | `get_dashboard`, `list_applications`, `list_policies`, `get_policy`, `list_rules`, `get_rule_schema`, `list_signature_sets` | Metadata, aggregates, status and audit/history; no request records or client addresses |
| Evidence | `get_attack_summary`, `list_access_logs`, `get_request_details`, `explain_request`, `list_evidence`, `replay_rule` | Traffic summary and event tail (request records and client addresses), retained samples, details with samples, offline replay, read-only decision explanations |
| Draft | `propose_rule` | Create disabled custom rule proposals |
| Enforce | `activate_rule`, `disable_rule`, `save_policy` | Modify/activate/disable/rollback rules, policies, signatures and feeds |
| Configuration | — | Applications, routing/headers/proxy trust/exemptions, address objects/groups, Geo, rate-state and traffic settings; can affect security boundaries |
| Certificates | — | Upload/replace/delete certs, DNS credentials, issuance/jobs and directory lookup (only through `management_operation`: it contacts the CA); no stored secret readback |
| Agent administration | — | Read key metadata, revoke keys, enable/disable endpoint; cannot create keys/accounts |

Every key also receives `management_read`, `management_operation`, `list_management_operations`, `get_management_contract`, `get_agent_skill` and `simulate_rule_impact`; these are not scope-gated and each route keeps its own scope.

Permissions cover the whole workspace by default. A key can be bounded to a set of applications (`application_scope`), enforced on its every call: out-of-scope writes are refused and audited, out-of-scope reads return nothing. A `tighten_only` key may only raise protections: it edits only its own rules, activates blocks for 60–3600 seconds and saves only tightening policies, under hard caps (`max_active_blocks` simultaneous blocks, `max_exclusion_seconds` exclusion lifetime).

Connecting IP restrictions use the socket peer and ignore forwarded headers; behind NAT/proxies this can be the shared egress address, so never change a proxy host's trust list to evade MCP source checks. PostgreSQL authorizes every MCP HTTP request; revocation, disabled access and source edits apply to the next request, and database loss denies agent access while existing proxy snapshots keep serving.

Handle failures:

- 401: key absent, expired or revoked; report it, do not repeat the credential or create replacements.
- 403: source, Origin, transport or scope restriction; ask an administrator if authorized, never spoof headers to evade it.
- 404: endpoint disabled or resource unavailable; check discovery/current settings where possible.
- 409: concurrent edit or referenced resource; reload and reconcile, or remove references before deletion.
- 428: simulation missing, stale, expired, used or mismatched; re-simulate the exact operation, never bypass the receipt gate.
- 429/busy: back off within the operator's budget; do not start parallel retry storms.
- 503/database errors: retain the intended change, report failure and retry later if authorized; never report a mutation without readback.

MCP operation errors also arrive as tool results with `isError=true`; read the error, not the transport success. The transport is stateless, so a load balancer can route to any replica; it permits eight concurrent MCP HTTP requests per replica with a 30-second deadline, and long tasks such as queued Geo sync need later status polling.

Read keys can also authenticate management HTTPS `/metrics` scrapes while MCP is disabled; source, expiry and revocation rules still apply. Metrics carry no request payloads or client-IP labels.

Alert inbox/history reads use Read; acknowledgement, destination/trigger management and test sends use Configuration, independent of protection simulation. Application identity: Read exposes provider, access and session metadata without secrets; Configuration creates and tests providers and browses LDAP groups; Enforce edits or deletes providers, assigns access and revokes sessions; access PUT needs a simulation with synthetic identity groups. Normal reads never return destination URLs, tokens, signing secrets or OIDC/LDAP administrative credentials.
