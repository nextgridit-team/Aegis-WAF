# Permissions and connection

An administrator enables **Agent access**, creates a named expiring key and chooses allowed IP objects/groups. Point the agent's MCP client at the native management HTTPS URL ending in `/mcp` with `Authorization: Bearer <key>` from the client's secret store. Custom bearer credentials are required; OAuth discovery/browser consent is not implemented. Never put a real key in this file, tool arguments, example URLs, chat output or a committed MCP config.

| Scope | Authority |
| --- | --- |
| Read | Always available: application/policy/rule/certificate metadata, aggregates, status and audit/history; no request records or client addresses |
| Evidence | Live traffic summary and event tail (request records and client addresses), retained samples, details containing samples, offline replay, read-only request decision explanations |
| Draft | Create disabled custom rule proposals |
| Propose | Stage a simulated change for a person to approve in the console (`propose_change`, `list_proposals`); cannot apply changes |
| Enforce | Modify/activate/disable/rollback rules, policies, signatures and feeds |
| Configuration | Applications, routing/headers/proxy trust/exemptions, address objects/groups, Geo, shared rate-state and traffic settings; can affect security boundaries |
| Certificates | Upload/replace/delete certs, DNS credentials, issuance/jobs and directory lookup (only through `management_operation`: it contacts the CA); no stored secret readback |
| Agent administration | Read existing key metadata, revoke keys, enable/disable endpoint; cannot create keys/accounts |

Select only the scopes the operator's playbook needs. Scopes cover the whole workspace, not individual applications. Exact permitted routes come from `list_management_operations`; `get_management_contract` describes them one operation at a time when given an `operation` pattern (the unfiltered contract includes the full operation index). Use `management_read` for GET reads (it refuses every other method and is marked read-only for every key) and `management_operation` for changes; `management_operation` keeps accepting GET for existing clients. Both enforce the same per-route scopes. Convenience tools remain alongside the management tools. Even a key with every scope cannot create accounts, sessions or new keys.

A Propose key runs the same offline simulation, stores the exact operation, reason, result and expiry, and may keep at most 10 open proposals. A person approves or rejects in the console; approval re-simulates against the present configuration and asks the person to confirm when the result or configuration changed. Never describe a proposal as applied until `list_proposals` shows `approved` and readback confirms the configuration.

Connecting IP restrictions use the socket peer and ignore forwarded headers. Behind NAT/proxies this can be the shared egress address; do not change a proxy host's trust list to evade MCP source checks. PostgreSQL authorizes every MCP HTTP request. Revocation, disabled access and source edits apply to the next request; already authorized operations may finish within the deadline. Database loss denies agent access while existing proxy snapshots keep serving.

Handle failures:

- 401: key absent, expired or revoked. Report it; do not repeat the credential or create replacements.
- 403: source, Origin, transport or scope restriction. Ask an administrator if authorized; never spoof headers to evade it.
- 404: endpoint disabled or resource unavailable. Check discovery/current settings where possible.
- 409: concurrent edit or referenced resource. Reload and reconcile, or remove intended references before deletion.
- 428: simulation missing, stale, expired, used or mismatched. Re-simulate the exact operation; never bypass the receipt gate.
- 429/busy: back off and retry within the operator's budget; do not start parallel retry storms.
- 503/database errors: retain the intended change, report failure accurately and retry later if authorized. Do not report a successful mutation without readback.

MCP operation errors are also returned as tool results with `isError=true`; read the error rather than treating a transport success as a successful operation. The transport is stateless: a load balancer can route requests to any replica. It permits eight concurrent MCP HTTP requests per replica with a 30-second deadline; long tasks such as queued Geo sync need later status polling.

Read keys can also authenticate management HTTPS `/metrics` scrapes even while MCP is disabled. Source restrictions, expiry and revocation still apply. Metrics contain no request payloads or client-IP labels.

Alert inbox/history reads use Read. Acknowledgement, trigger/destination management and explicit test sends use Configuration; they are independent of protection simulation/version changes. Destination URLs/tokens/signing secrets are never returned by normal reads.

Application identity: Read exposes provider, access and session metadata without usable secrets. Configuration creates providers, tests connections and browses LDAP groups. Enforce edits/deletes providers, assigns application access and revokes sessions. Application access PUT requires a simulation with representative synthetic identity groups. OIDC/LDAP application sessions cannot mint administrative credentials.
