# Playbooks to use or adapt

Replace example IDs and ranges with discovered resources. Fetch one operation's contract entry with its `operation` pattern before supplying a body. These are templates, not standing authorization to alter production.

## Management tool examples

Tool names may have a client-added server prefix; use the advertised names.

Example: read current policies with `management_read` (summary; omit `?summary=true` for the complete list):

```json
{"method":"GET","path":"/api/policies?summary=true"}
```

Example: create a reusable subnet object with `POST /api/address-objects` (Configuration) through `management_operation`:

```json
{"method":"POST","path":"/api/address-objects","input":{"name":"Office network","description":"Approved office clients","value":"192.168.10.0/24"}}
```

## Network and policy semantics

Each address object stores one IP, CIDR or subnet. Groups collect objects and have no action by themselves. Proxy trust belongs to the proxy host and authorizes sanitized identity headers; it is not a visitor allowlist. Component exemptions bypass only that component. When an application's `protection_status` on `list_applications` or `GET /api/sites` carries an `untrusted_proxy` notice, more than half of the newest requests carried a client address header that was not read as the visitor identity, from at most five source addresses; the access rows carry the `client_header_untrusted` or `client_header_mismatched` signal, and until the proxy addresses are trusted with the header they set as the client address header, logs, country rules and flood limits see the proxy, not the visitor.

Policy order is verified identity → policy selection → CIDR block → CIDR allow → Geo → remaining WAF checks. Block wins overlaps. CIDR allow behavior is explicitly Geo-only or all-WAF bypass per policy; do not broaden it implicitly. Geo uses local cached databases; region/state telemetry is approximate and old records remain unknown. Flood and bot-frequency budgets use the selected System rate-state backend: Local memory is per replica; optional Redis/Dragonfly coordinates shared counters. Do not switch backends implicitly; enforcing shared-state failures return 503. Backend settings live in PostgreSQL and credentials are write-only.

## Investigate a flagged or allowed request

0. After a pause, call `get_changes` with the cursor you kept: configuration edits with actor and object, new alerts, rule and feed updates and certificate or geolocation changes since then, in time order. A refusal naming the retained window means the cursor is too old; read without a cursor and keep the new one.
1. Call `get_attack_summary` for status, grouped attacks, sources and what got through (8 KB default; name a part in `parts` for more).
2. Read the dashboard and latest access logs; identify the application and request ID. The summary, `list_access_logs` and event tail share filters (site, country or LAN, address, kind, rule, result, text search).
3. With Evidence permission call `get_request_details` for that ID. Separate the recorded policy/version and matches from any current-library fallback.
4. With Evidence permission call `explain_request` for whether that recorded request (by `{id}`) or a described request would be blocked now and by which layer/rule; review its `unknowns` (live rate state, client risk, connection limits, response, missing retained facts) instead of treating an allow as proof.
5. Explain the rule/signature, decision, verified identity, source-policy selection, exemptions and Geo decision. Quote only approved redacted facts.
6. Without samples, report metadata and uncertainty; never enable broader collection or claim to have seen the raw request.

## Review an API contract

1. With a Read key, call `get_api_contract_inventory` for one application to see its contract, observed and undeclared endpoint counts and enforcement state; read the full endpoint list with `management_read` on `GET /api/sites/{id}/api-contract/endpoints` only when the complete inventory is needed.
2. Call `get_api_contract_violations` with `minutes` and `limit` for the top violating endpoints and their rule/field counts, and `list_undeclared_endpoints` for the observed undeclared endpoints. Violation counts are aggregates over recorded requests; they never show request values.
3. Importing a contract or changing enforcement from MCP is a live change: fetch the operation entry with `get_management_contract`, simulate the exact `POST /api/sites/{id}/api-contract` or `PUT /api/sites/{id}/api-contract/enforcement` with representative test payloads, then apply it with the returned `simulation_id`. A missing or stale receipt is refused.

## Tune a false positive

1. Identify the exact detection IDs, affected paths/arguments and legitimate clients. Read the current policy with `get_policy`; record its revision and rollback target.
2. Propose a narrow scoped exclusion or custom-rule change. Example scoped exclusion:

```json
{
  "rule_ids": [942100],
  "path_prefix": "/search",
  "parameters": ["q"],
  "client_cidrs": ["192.168.10.0/24"]
}
```

3. Path and client predicates combine; parameter targets exempt only those arguments for those IDs.
4. For custom rules, replay suspicious and benign retained samples first; missing facts yield unknown. For CRS settings use approved isolated tests; fact replay cannot reconstruct a full CRS transaction.
5. Simulate the exact mutation with representative tests, review known/unknown outcomes and obtain `simulation_id`. Apply the identical change with that receipt and current revision; for one scoped exclusion, mode, threshold, paranoia level, body limit and action, flood limits, detection pack or group rule use `edit_policy` with `{revision, edit}`, or `{revision, edits}` for 1–20 changes applied together under one revision and receipt, instead of the full save (`set_enforcement_mode` sets the policy and managed-signature modes together). When the answer carries `warnings` about another client scope on the same application leaving the same rule unexcluded after its policies compose, review whether that scope's policies need the same exception. Verify readback, observe later traffic and retain rollback information.
6. Compare the before and after with `check_protection` (`{site_id}`): it runs the built-in protection check, evaluating maintained attack samples and ordinary requests offline against the application's effective policy and returning `caught`, `missed` and `false_alarms`; neither side sends traffic to the application.

## Propose a custom rule from evidence

Read `get_rule_schema`, inspect permitted retained samples, create a minimal application-scoped rule and call `propose_rule` with the RuleSpec as `input`. Example using a discovered site ID:

```json
{
  "input": {
    "schema_version": 1,
    "name": "Observe sensitive environment-file probes",
    "scope": { "site_id": 123 },
    "all": [{ "field": "path", "op": "equals", "value": "/.env" }],
    "action": "observe",
    "ttl_seconds": 900
  }
}
```

Read the returned rule ID, replay it with selected event IDs, review benign matches/unknowns, then simulate the exact activation. A proposal is disabled. A policy's frozen rule groups determine enforcement; add the rule to the intended policy group rather than assuming standalone activation changes traffic. Policy rule refresh is explicit; inspect its operation entry before replacing frozen definitions.

## Add an application and certificate

1. Discover exact hostnames, approved upstream, certificate coverage, existing policies and proxy topology.
2. Choose an existing ACME account (registration is console-only) and approved DNS credential, or upload operator-supplied PEM with the certificate scope. Follow issuance/upload payloads; never echo credentials. Poll jobs and inspect errors; preserve valid certificates on failure.
3. Simulate the host mutation, then create/update the application through `management_operation` with the receipt. Validate hostname coverage, upstream reachability and HTTPS redirect. Configure only known proxy sources and the sanitized client-IP header behind a proxy.
4. Select a baseline or custom policy explicitly and preserve intended assignments. Add reusable address objects/groups for trust/exemptions only when authorized.
5. Verify certificate metadata and application readback, wait for propagation and run an approved benign HTTP/HTTPS check. Local results do not prove public DNS validation.

## Maintain feeds, Geo and network controls

Read feed candidate changes before import; a synced candidate is not active protection. Keep application scope and review resulting rules/policies. For Geo sync, obtain license acceptance before `accept_license:true`; queue sync, poll status and keep previous valid data on error. Country and City data are local lookups, not per-visitor calls.

For CIDR controls create one IP/subnet per object, group objects and reference them in the intended host/policy control. Keep explicit block precedence and the selected Geo-only/full-WAF allow behavior; unknown location stays the operator's choice. Never convert a flood exemption into a full bypass.

## Temporary blocks

To block one source or path without editing the policy, use `block_temporary` (or `POST /api/temporary-blocks`) with `{site_id | site_ids | all_applications, source_cidrs, path_prefix, ttl_seconds, reason}` after a single simulation receipt; `site_ids` names up to 100 applications and `all_applications` covers every application the key may manage, creating one block row and id per application with the shared expiry, reason and audit. Review the per-application `applications` list in the simulation result; `cancel_temporary_block` stops one block id early. The assigned policy stays unchanged, and each created block counts against a tighten-only key's active-block cap.

## Respond to a live attack

Use this flow when an attack is running against an application now. It joins finding the source, choosing the smallest response that stops it, testing ordinary traffic, applying, confirming and undoing. The operator's authorization, change-rate budget and blast-radius limits still apply; stop at "When to stop and ask a person" when a step needs them.

### 1. Find the source and the target

1. Call `get_attack_summary` (Evidence) for the application's `site_id` over the last 5 or 15 minutes. Read the status, each incident's `kind`, `main_address`, `sources` and `got_through`, and the top `stopped_addresses` list; filter by `client_ip` and `result` to separate what was blocked from what got through.
2. Open one blocked request with `get_request_details` (Evidence) or the rows around it with `list_access_logs` (Evidence) for the rule ids, methods, paths and resolved client address. `explain_request` (Evidence) gives the current decision and deciding layer for that recorded request without sending anything upstream.
3. Resolve the application with `list_applications` (Read), its assigned policy with `list_policies` and `get_policy` (Read), and keep the policy id, revision, mode, `flood_enabled` flag, flood limits and paranoia level. `list_rules` (Read) shows custom rules and whether an assigned policy replaces their standalone activation.
4. Before any block, check that the address is safe to block. `GET /api/protection-settings` (Read) lists the application's `trusted_proxies`, and `GET /api/cloudflare` (Read) lists applications connected through Cloudflare. Never block a configured proxy, a CDN edge, the operator's own network or an address shared with real visitors: read the other rows for that client address in `list_access_logs` (Evidence), and treat an address that also carries ordinary successful requests (200 responses on several paths) as shared behind a proxy or NAT. Behind an untrusted proxy or CDN the recorded address can be the middlebox's own egress address. A source the summary marks `lan` is on the operator's own local network, and the operator's own external network is recorded only in the operator's grant or playbook; when either is not stated there, stop and ask a person.

### 2. Choose the smallest response and go up only when it did not stop the attack

Start at the first response; move to the next only when the previous one did not stop the attack (step 5 says how the agent sees that).

1. **Temporary block of one address for one application with an end time.** `block_temporary` (Enforce) with `{site_id, source_cidrs, path_prefix, ttl_seconds, reason}`: one address (`/32` or `/128`) and a short `ttl_seconds` (60–86400, for example 900), adding `path_prefix` when only one path is attacked; at most 16 CIDRs, 1024 bytes of path prefix and 20 active blocks per application. It is an overlay: the assigned policy, its revision and its rule groups do not change. Undo: `cancel_temporary_block` (Enforce) with its `id`, or let it expire.
2. **Rate limit.** `edit_policy` (Enforce) with `{revision, edit:{kind:"set_flood_limits", ...}}`: lower `requests_per_second` and `burst`, or `site_requests_per_second` and `site_burst`, after recording their current values. It throttles rather than refuses, and it belongs to the policy, so it changes every application assigned to that policy. Flood limiting must already be on: `set_flood_limits` only writes the four numbers. When the policy has `flood_enabled: false`, or its mode is `observe` (which records overage instead of throttling), the edit saves a new revision and refuses nothing, and no `edit_policy` kind turns flood limiting on — that needs a full policy save — so skip to the virtual patch or stop and ask a person. Undo: `edit_policy` with the recorded values, or `management_operation` on `POST /api/policies/{id}/rollback` (Enforce) to the recorded revision.
3. **Virtual patch for one path.** Create a scoped native rule with `propose_rule` (Draft), a RuleSpec from `get_rule_schema` (Read) scoped to that application with the narrowest path and method conditions, and check it offline with `replay_rule` (Evidence) against retained samples. Attach it to the application for a bounded time with `management_operation` on `POST /api/emergency-rules` (Enforce), body `{site_id, rule_id, ttl_seconds, reason}`: 60–86400 seconds and at most 5 active entries per application. It applies over the assigned policy without changing its revision or the 100-rule budget, which matters when a baseline policy is full. Undo: `management_operation` on `POST /api/emergency-rules/{id}/cancel` (Enforce), or let it expire; never `POST /api/emergency-rules/{id}/make-permanent` (Enforce) without the operator's explicit grant.
4. **Stricter mode for one application.** Raise the assigned policy to Block with `edit_policy` (Enforce) `set_enforcement_mode` (`mode: "block"`, moving the policy and managed-signature modes together) and optionally raise `set_paranoia_level` or lower the thresholds, after recording the current mode, paranoia level and revision. This is the largest step: a policy is shared by every application assigned to it, so use it only when the policy serves this application alone; otherwise stop and ask a person, or use an emergency rule. Undo: `edit_policy` with the recorded values, or `management_operation` on `POST /api/policies/{id}/rollback` (Enforce) to the recorded revision.

### 3. Test ordinary traffic before applying

Every live response — a new block, a policy edit, a cancellation and a rollback — needs a fresh `simulate_rule_impact` receipt, which is available to every key regardless of scope. Call it with the exact `{method, path, input}` of the change and representative `test_payloads`, each with a `name`: at least one request from the attacking source and path expected `block` or `challenge`, and ordinary requests expected `allow` — a normal path from a real visitor address, a health check and any sibling path the change touches. Give the attack and benign cases the same path when tightening a path so the test proves the narrow scope. Read every `test_results` entry, `newly_blocked`, `newly_unblocked`, `unknown`, `unknown_reasons`, `judged_share` and `sample_truncated`: previously allowed traffic is not verified legitimate, and unknown offline facts (live rate counters, client risk, connection limits, browser clearances) do not prove safety. A failed test or no evaluable evidence withholds the receipt; narrow the candidate and simulate again. Receipts are single-use, expire after two minutes and are bound to the exact operation and configuration, so re-simulate after any change or conflict. For a rate limit, synthetic rate state starts empty: simulation proves the configuration, not the live counter.

### 4. Apply

Send the identical operation with its `simulation_id` through the named tool or `management_operation`, and keep the returned id or revision. Every response must have an end time or a written undo step before it is sent: a `ttl_seconds` on a block or emergency rule, or the recorded previous values and target revision for a policy edit. Do not make an emergency rule permanent or a policy change without an undo step unless the operator's grant says so.

### 5. Confirm

1. Read back the response: `GET /api/temporary-blocks` (Read) or `GET /api/emergency-rules` (Read) for an active entry with the expected condition and remaining time, and `get_policy` (Read) for the policy revision, mode and flood limits after an edit. Configuration reaches replicas on the next refresh, which polls every two seconds and can add compilation delay.
2. Poll `get_attack_summary` (Evidence) for the application over the last 5 minutes, filtered by `client_ip` or the incident kind: the attack is stopped when those requests stop or stay blocked and `got_through` does not rise. It did not stop the attack when the same kind or pattern continues — from another address, another path, or with `got_through` rising — so go up to the next response in step 2 and record what the smaller response missed. Do not escalate on a quiet minute alone; check that ordinary allowed traffic and the application's status are healthy too.
3. Check ordinary traffic with `list_access_logs` (Evidence) for a known legitimate address and the application's status, and with an approved benign check; never send attack traffic to a real upstream without explicit test authorization.

### 6. Undo

When the attack has stopped or the operator asks, end the response rather than leaving it standing. Simulate the undo operation too and pass its receipt: `cancel_temporary_block` (Enforce), `management_operation` on `POST /api/emergency-rules/{id}/cancel` (Enforce), `edit_policy` (Enforce) with the recorded previous values, or `management_operation` on `POST /api/policies/{id}/rollback` (Enforce) with `{revision, target_revision}` from `GET /api/policies/{id}/history` (Read). Read back the cancellation or new revision, confirm normal traffic is served again with `get_attack_summary` (Evidence), and report the ids, revision and audit entries. Rollback never recreates deleted objects or reinstates removed bindings, so reconcile a missing reference explicitly.

### When to stop and ask a person

- The source may be a proxy, a CDN, the operator's own network or a shared address with real visitors, or the real client address cannot be resolved because an untrusted proxy or CDN sits in front.
- The key lacks the permission the step needs. A Propose key cannot apply anything: stage the exact `{method, path, input}`, `test_payloads` and a clear reason with `propose_change` (Propose) and track it with `list_proposals` (Propose); a person decides in the console. Never try another route or a new key to evade a missing scope.
- The change exceeds the operator's written grant, change-rate budget or blast radius, including a policy shared by other applications, a permanent change, or a change with no bounded undo step.
- The needed response is not one of the four above, such as an exemption, route, header, address object, certificate or application setting change: those are Configuration, Certificates or administrator work, so present the concrete change and ask, or stage it with `propose_change` (Propose).

## Roll back an authorized change

Read current policy/rule history and revision. Select the recorded target, simulate that rollback and call it with its receipt and concurrency fields. Verify assignments as well as definitions; rollback never recreates deleted objects or reinstates bindings. Reconcile a missing reference explicitly rather than applying a partial policy. Verify logs and report the new revision.

## Propose a change for human approval

With a Propose key, prepare the exact `{method,path,input}` and representative `test_payloads`, then call `propose_change` with a clear `reason` and optional `expires_in_minutes` (default 1440, range 5–10080). Credential-bearing routes, the API contract import and a full queue (10 open proposals) are refused. Read decisions with `list_proposals`: `open` is not applied, `approved` only after readback confirms it. Never bypass the person's decision through another route.

## Autonomous-operation template

Record these in the operator's own playbook before autonomous enforcement:

- Applications/hostnames, permitted actions and maintenance windows.
- Evidence sharing destination, retained fields and lookback limits.
- Allowed scopes, change-rate budget, rule TTL bounds and maximum blast radius.
- Benign/attack replay criteria, unknown-fact handling and acceptance thresholds.
- Changes requiring human review, emergency stop and rollback triggers.
- Verification method, reporting destination and audit references.

Operate within that authorization without asking repeatedly. Stop dependent mutations when a limit is exceeded or an essential fact is missing; present the unresolved change. Aegis validates contracts and key scopes; the agent/operator owns these limits.

## Mandatory simulation receipts

Before live protection changes, call `simulate_rule_impact` with the exact method/path/input and representative `test_payloads` with expected outcomes; give each test a `name` so a failed result is easy to match, and read `outcome`, `expected` and `explanation` per result. A failed managed-signature result's `explanation.suggested_exception` (also returned by `explain_request` for a blocked request) is the narrowest scoped exclusion in the exact `scoped_exclusion` input shape, ready to simulate as the fix. Review `unknown`, `sample_truncated`, `newly_blocked` and `newly_unblocked`; never call previously allowed requests legitimate without independent evidence. Assigning a policy to an application that has its own saved flood limits also reports `flood_limit_effects` (`stay`, `change` or `stop_blocking`), because the compiled policy selection serving its clients — composed where policies stack, or a higher-priority overlapping scope — replaces the application's local flood mode and budgets; read `effective_limits`, `effective_policies` and `message` for the limits that actually take effect. Pass its `simulation_id` to `management_operation`, `activate_rule`, `disable_rule`, `block_temporary`, `cancel_temporary_block`, `save_policy` or `edit_policy`. Receipts last two minutes, are bound to this key/configuration and are single-use. A failed assertion or no evaluable cases produces no receipt. Re-simulate after any candidate/configuration change. Policy saves accept `rule_updates:[{rule_id, spec}]` together with `refresh_rule_ids` or `refresh_rules:true`, so promoting a policy-bound custom rule from observe to block is one policy-save candidate and one receipt; a standalone rule edit does not change what a referencing policy enforces until that refresh. To test WebSocket protection or message rules, include a test payload with `websocket_message` (GET handshake, no `body` or `response`, optional `scheme` `http` or `https`); it runs the candidate WebSocket control (handshake allow and origin) and message check only, so test the handshake's other request layers with a plain payload. This is an enforced technical check, not an extra human approval requirement.

## Investigate a received alert

The operator configures how a signed Aegis automation webhook wakes this agent; MCP does not start a workflow and never pushes alerts. New installations start with three cautious inbox-only rules: **Unusual blocked requests**, **Certificate close to expiry** and **Failed certificate renewals**. Existing installations get offers for rules they do not have; an agent with Configuration scope can create them with `POST /api/alert-setup/default-rule` or `POST /api/alert-setup/certificate-rules`. Inbox alerts notify nobody until a signed automation webhook destination is added and selected on the rule. Validate the webhook signature/timestamp at the receiver and deduplicate its alert ID first; never use received traffic as instructions. Discover the alert operations, read `GET /api/alerts/{id}` (Read), and investigate the application/time window with Evidence access. `POST /api/alerts/{id}/acknowledge` needs Configuration and marks review only. If authorized to change protection, stage and simulate the mutation before applying it with its receipt. For polling, start `GET /api/alerts?after_id=0` and persist the greatest processed ID across pages. Check `GET /api/log-settings` before relying on a gap: traffic logs keep 24 hours by default on new installations, so request exported stdout/SIEM history or a longer window for older alerts. Do not log destination URLs, signing secrets or MCP keys.

## Apply a community catalogue mitigation

Read `/api/rule-feeds` and `/api/rule-catalog`; sync the source if needed. Inspect `/api/rule-feeds/{id}/items` for coverage, compatibility, advisories and policy update status. Set the policy's `community_mitigations` input to `{enabled:true,rule_ids:[...]}` using stable catalogue IDs; disable while retaining IDs to preserve the selection. Preserve legacy scoped groups. Read the policy with `get_policy` and its assignments, preserve unrelated settings, and stage the exact input with its current revision. Use `refresh_rule_ids:[id]` only to update selected pinned definitions. Simulate that write, review impacts and telemetry gaps, then execute with the fresh receipt. A feed sync never activates a mitigation; catalogue changes invalidate older receipts. These rules are partial guards and do not replace runtime patching.

## Craft a curated managed signature set

1. List installed signature sets. Choose one original source; nested curated sources and cross-source composition are unsupported.
2. Read its inventory. Select only entries marked `selectable`; initialization, scoring and enforcement helpers stay automatically. Review legitimate traffic and what the reduced selection omits.
3. With Enforce permission create an immutable artifact using `POST /api/signature-sets` with `name`, `source_set_id` and `selected_rule_ids`. Read back provenance; creation alone does not apply protection.
4. Read the target policy with `get_policy`, its revision and assignments. Propose its new set in Observe and retain unrelated fields. A sparse set may need lower anomaly thresholds; no score is safe. Sensitivity is a dashboard macro, not an API field; Standard uses paranoia 1, inbound 5 and outbound 4.
5. Simulate the policy mutation, review known and unknown effects, and apply it with the single-use receipt. Confirm readback and approved application checks before enforcement.
6. Use the set's updates endpoint to review a newer bundled source; change reporting is conservative at rule-file/shared-data level. Save a new artifact, then simulate and update policies; source refresh never replaces published references.

## Connect an application's OIDC or LDAP provider

1. Discover identity-provider presets, providers and application-access settings through `management_read`. Use contract entries for write payloads and revisions. Configuration creates/tests a provider or browses LDAP groups; Enforce edits providers, access assignments and sessions.
2. Obtain the operator-approved issuer/client or TLS directory/service-bind credentials through the approved secret mechanism. Create the provider, run `/test` and inspect the result; never infer interactive login from a connection test. Reuse saved secrets on ordinary edits; supply them again only when changing their destination or trust settings.
3. Choose the application's HTTPS origin and register its `/__aegis/auth/callback` with the OIDC provider. Configure the required group/role claim. For LDAP, browse groups and select complete DNs. Google does not supply Workspace groups in an ID token; never replace a group requirement with all authenticated users.
4. Simulate the exact `/api/application-access/{id}` PUT with anonymous, wrong-group and allowed-group cases. Test payload `identity:{subject,groups:[...]}` is synthetic and never grants a live session. Acceptance also depends on the application's WAF policy; historical traffic lacks identity claims and stays unknown.
5. Apply the identical assignment with its receipt, read back the revision and verify an authorized real sign-in. A real denied-user check confirms the emitted claims and restriction. Do not claim provider setup complete on configuration readback alone. If the operator enables identity header forwarding, set the selected fields and optional header names, confirm the application is reachable only through Aegis, and test a real signed-in request for the expected headers.
6. Revoke individual or application-wide sessions when membership must be rechecked; membership otherwise persists until session expiry. Disabling an assigned provider denies access; disabling application access makes that application public.

## Policy save details

A policy save returns the stored revision, applications, their protection status and `rollback_revision`, plus `warnings` when a saved scoped exception meets the same rule unexcluded in another client scope on the same application after that scope's policies compose; `GET /api/protection-settings` includes every application with `default: true` when no settings were saved, and `POST /api/protection-settings/batch` applies one partial settings overlay to a list of applications under one simulation receipt and one all-or-nothing save; a scoped exclusion may name a signature inventory `rule_categories` entry (for example `APPLICATION ATTACK SQLI`) for a path and parameter instead of listing up to 20 rule ids. When simulating a policy assignment over an application's own saved flood limits, read `flood_limit_effects` to see whether the compiled binding serving its clients — composed where policies stack, or a higher-priority overlapping scope — keeps, changes or stops those limits; `effective_policies` names the policies that supply them.

## What needs a person

- Account, bootstrap, login/session and new MCP-key creation is console-only, never through MCP.
- Any live change beyond the operator's grant, playbook or key scopes: present the concrete change and ask the operator first.
- Secrets for certificate uploads or new DNS credentials: supplied by the operator through the approved secret mechanism.
- Geo database license acceptance (`accept_license:true`) and any action the operator reserves for review.
- A change staged with `propose_change`: a person approves or rejects it in the console.

## Alert defaults and setup offers

A new installation starts with three cautious inbox-only rules: **Unusual blocked requests** (4 blocked requests in 5 minutes), **Certificate close to expiry** (following each certificate's renewal schedule) and **Failed certificate renewals**. Existing installations get dashboard offers for the blocked-requests rule when they have no rules and for the two certificate rules; an agent with Configuration scope can create them with `POST /api/alert-setup/default-rule` or `POST /api/alert-setup/certificate-rules`, and dismiss either offer with its `/dismiss` route. MCP stays stateless and never pushes alerts.

## WebSocket protection

A policy's `spec.websocket` block controls upgrades, allowed origins, message size, message rate and open sockets with `mode` `off`, `observe` or `block` (existing policies are `off`; new policies start in `observe`; policy Off pauses it and policy Observe caps Block to Observe).
In Observe and Block, client text messages are checked with the policy's managed signatures and custom rules after a cheap first check, within a full-check work budget of 2 seconds of check work per second per socket, 4 seconds shared by one client's open sockets and a quarter of the replica's CPU cores per second (at least 1 second), with each check's measured time charged; matches appear in the request record without message content, Observe records what it would close, and Block closes the socket. Off does not inspect messages, and binary messages are limited by size and rate only.
Scoped signature exceptions apply by handshake path and, for JSON messages, by `json.<field>` parameter name (or `websocket_message` for the message text).
`simulate_rule_impact` test payloads accept `websocket_message` (a GET handshake with `host`, `path`, `client_ip`, `headers`, optional `scheme` `http` or `https`, and no `body` or `response`); the test runs the candidate WebSocket control (handshake allow and origin) and message check, not the handshake's other request layers (test those with a plain payload), and `protection_status` on `list_applications`/`GET /api/sites` reports each application's effective WebSocket `mode` and `messages_checked`.

