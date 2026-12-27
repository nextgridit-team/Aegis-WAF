# Permissions and connection

An administrator enables **Agent access**, creates a named expiring key and chooses allowed IP objects/groups. Configure the agent's MCP client with the native management HTTPS URL ending in `/mcp` and `Authorization: Bearer <key>` from its secret store. Custom bearer credentials are required; OAuth discovery/browser consent is not implemented. Never put a real key in this file, tool arguments, examples, chat output or a committed MCP config.

| Scope | Authority |
| --- | --- |
| Read | Always available: application/policy/rule/certificate metadata, aggregates, status and audit/history; no request records or client addresses |
| Evidence | Live traffic summary and event tail (request records and client addresses), retained samples, details containing samples, offline replay, read-only request decision explanations |
| Draft | Create disabled custom rule proposals |
| Propose | Stage a simulated change for console approval (`propose_change`, `list_proposals`); cannot apply changes |
| Enforce | Modify/activate/disable/rollback rules, policies, signatures and feeds |
| Configuration | Applications, routing/headers/proxy trust/exemptions, address objects/groups, Geo, shared rate-state and traffic settings; can affect security boundaries |
| Certificates | Upload/replace/delete certs, DNS credentials, issuance/jobs and directory lookup (only through `management_operation`: it contacts the CA); no stored secret readback |
| Agent administration | Read existing key metadata, revoke keys, enable/disable endpoint; cannot create keys/accounts |

Select only the scopes the operator's playbook needs. Scopes cover the whole workspace, not individual applications. Exact permitted routes come from `list_management_operations`; `get_management_contract` describes one operation at a time given an `operation` pattern. Use `management_read` for GET reads (refusing every other method, marked read-only for every key) and `management_operation` for changes (still accepting GET for existing clients); both enforce the same per-route scopes. Even a key with every scope cannot create accounts, sessions or new keys.

A Propose key stages a simulated change for a person to approve or reject in the console; it cannot apply changes and may keep at most 10 open proposals. Approval re-simulates and asks to confirm when the result or configuration changed.

Connecting IP restrictions use the socket peer and ignore forwarded headers; behind NAT/proxies this can be the shared egress address, so do not change a proxy host's trust list to evade source checks. PostgreSQL authorizes every MCP request. Revocation, disabled access and source edits apply to the next request; in-flight operations may finish within the deadline. Database loss denies agent access while existing proxy snapshots keep serving.

Handle failures:

- 401: key absent, expired or revoked. Report it; never repeat the credential or create replacements.
- 403: source, Origin, transport or scope restriction. Ask an administrator if authorized; never spoof headers.
- 404: endpoint disabled or resource unavailable. Check discovery/current settings where possible.
- 409: concurrent edit or referenced resource. Reload and reconcile, or remove intended references before deletion.
- 428: simulation missing, stale, expired, used or mismatched. Re-simulate the exact operation; never bypass the receipt gate.
- 429/busy: back off within the operator's budget; never start parallel retry storms.
- 503/database errors: retain the intended change, report failure accurately and retry later if authorized. Report no mutation success without readback.

MCP operation errors return as tool results with `isError=true`; read the error rather than treating transport success as success. The transport is stateless: a load balancer can route to any replica. It permits eight concurrent MCP HTTP requests per replica with a 30-second deadline; long tasks such as queued Geo sync need status polling.

Read keys can also authenticate management HTTPS `/metrics` scrapes while MCP is disabled. Source restrictions, expiry and revocation still apply. Metrics contain no request payloads or client-IP labels.

Alert inbox/history reads use Read. Acknowledgement, destinations and test sends use Configuration; they are independent of protection simulation/version changes. Destination URLs/tokens/signing secrets are never returned by normal reads.

Application identity: Read exposes provider, access and session metadata without usable secrets. Configuration creates providers, tests connections and browses LDAP groups. Enforce edits/deletes providers, assigns application access and revokes sessions. Application access PUT requires a simulation with representative synthetic identity groups. OIDC/LDAP sessions cannot mint administrative credentials.
