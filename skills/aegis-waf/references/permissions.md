# Permissions and connection

An administrator enables **Agent access**, creates a named expiring key and chooses allowed IP objects/groups. Configure the agent's MCP client with the native management HTTPS URL ending in `/mcp` and `Authorization: Bearer <key>` from its secret store. Custom bearer credentials are required; OAuth discovery/browser consent is not implemented. Never put a real key in this file, tool arguments, examples, chat output or a committed MCP config.

| Scope | Tools | Authority |
| --- | --- | --- |
| Read (always included) | `get_dashboard`, `get_posture`, `get_action_report`, `list_applications`, `list_policies`, `get_policy`, `list_rules`, `get_rule_schema`, `list_signature_sets`, `get_changes`, `get_api_contract_inventory`, `get_api_contract_violations`, `list_undeclared_endpoints`, `check_protection` | Always available: application/policy/rule/certificate metadata, aggregates, status, audit/history and compact API contract reads; no request records; the attack-stopping suggestions list is readable and the addresses it names are validated public ones; the built-in protection check evaluates maintained server-side samples only; the posture summary reads one application's policy, current counts, upstream health, baseline, top rules and open alerts; the action report summarizes what one temporary block, emergency rule or activated rule stopped and whom it hit from retained access logs |
| Evidence | `get_attack_summary`, `list_access_logs`, `get_request_details`, `explain_request`, `list_evidence`, `replay_rule` | Live traffic summary and event tail (request records and client addresses), retained samples, details containing samples, offline replay, read-only request decision explanations |
| Draft | `propose_rule` | Create disabled custom rule proposals |
| Propose | `propose_change`, `list_proposals` | Stage a simulated change for a person to approve or reject in the console; cannot apply changes |
| Enforce | `activate_rule`, `disable_rule`, `block_temporary`, `cancel_temporary_block`, `save_policy`, `edit_policy` | Modify/activate/disable/rollback rules, policies, signatures and feeds, make small named policy edits, and place or cancel temporary per-application blocks; these convenience tools sit beside `management_operation` |
| Configuration | — | Applications, routing/headers/proxy trust/exemptions, address objects/groups, Geo, shared rate-state and traffic settings; can affect security boundaries |
| Certificates | — | Upload/replace/delete certs, DNS credentials, issuance/jobs and directory lookup (only through `management_operation`: it contacts the CA); no stored secret readback |
| Agent administration | — | Read existing key metadata, revoke keys, enable/disable endpoint; cannot create keys/accounts |

Every key also receives `management_read`, `management_operation`, `list_management_operations`, `get_management_contract`, `get_agent_skill`, `get_agent_identity` and `simulate_rule_impact`; these are not scope-gated, and the two management tools dispatch each route at its own required scope.

Select only the scopes the operator's playbook needs. Permissions cover the whole workspace by default; a key can instead be bounded to a set of applications (`application_scope`), enforced on the key's every call — out-of-scope writes are refused and audited and out-of-scope reads return nothing — and a `tighten_only` key may only raise protections: it edits only its own rules, activates blocks for 60–3600 seconds, places temporary blocks on one application, a `site_ids` list or every application in its scope, and saves policies that only tighten (turning flood protection on and lowering client, application and endpoint rate budgets above the documented floors are allowed; raising, removing, reordering, disabling or going below the floor is refused), under hard caps (`max_active_blocks` simultaneous blocks, `max_exclusion_seconds` exclusion lifetime). Exact permitted routes come from `list_management_operations`; `get_management_contract` describes them one operation at a time when given an `operation` pattern (the unfiltered contract includes the full operation index). Use `management_read` for GET reads (it refuses every other method and is marked read-only for every key) and `management_operation` for changes; `management_operation` keeps accepting GET for existing clients. Both enforce the same per-route scopes. Convenience tools remain alongside the management tools. Even a key with every scope cannot create accounts, sessions or new keys.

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

MCP operation errors are also returned as tool results with `isError=true`; read the error rather than treating a transport success as a successful operation. A structured refusal's error text is a JSON object with `error`, `code`, `field`, `received`, `limit` or `allowed`, `hint` and, when several checks failed, `problems`. The transport is stateless: a load balancer can route requests to any replica. It admits up to 64 concurrent MCP HTTP requests per replica (24 per key, 16 authorization checks); a full request waits up to two seconds, then receives HTTP 429 with Retry-After. Simulations keep two concurrent runs per replica. Requests have a 30-second deadline; long tasks such as queued Geo sync need later status polling.

Read keys can also authenticate management HTTPS `/metrics` scrapes while MCP is disabled. Source restrictions, expiry and revocation still apply. Metrics contain no request payloads or client-IP labels.

`get_changes` uses Read, returns only entries for the key's applications when application-scoped, and is delivered at least once while changes settle (deduplicate on type and id); an old cursor is refused with a clear message.

`get_posture` uses Read and returns one application's posture summary from one bounded snapshot: policy, current 15-minute counts and upstream health, trailing 4-hour baseline and deltas, top rules and open alerts. An application-scoped key sees only its own applications; the default answer is at most 4 KB.

`get_action_report` uses Read and takes `{"kind":"temporary_block"|"emergency_rule"|"activated_rule","id":<action id>}`. It returns what the action refused from the retained access logs: requests, distinct source addresses, applications and top stored path classes, sources that look like normal visitors (signed-in session, passed challenge, ordinary use before, with the reason; it says looks like, never is), whether a refused source came back another way while active or after the end, which part of the period the logs no longer cover, and a short keep, narrow or end result with its numbers. Nothing is changed. It is bounded to 200 analysed addresses, 10 paths, 10 samples and 8 KB; an application-scoped key sees only its own applications.

Alert inbox/history reads use Read. Acknowledgement, destinations and test sends use Configuration; they are independent of protection simulation/version changes. Destination URLs/tokens/signing secrets are never returned by normal reads.

Application identity: Read exposes provider, access and session metadata without usable secrets. Configuration creates providers, tests connections and browses LDAP groups. Enforce edits/deletes providers, assigns application access and revokes sessions. Application access PUT requires a simulation with representative synthetic identity groups. OIDC/LDAP sessions cannot mint administrative credentials.
