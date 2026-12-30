## MCP simulation safety gate

MCP protection mutations require `simulate_rule_impact` followed by the exact operation with its `simulation_id`.
Receipts are single-use, expire after two minutes and bind the issuing key, candidate and the configuration the simulated result depended on: the stored routing, headers, protection settings, policies, rule library, feeds, resolved address objects and groups, declarations, active temporary blocks, access settings, API contracts and API contract enforcement settings of the applications it evaluated or the change touches, plus the shared rule catalogue, detection pack, signature set and identity provider inputs, plus the enabled-site routing table, geolocation database and rate-state settings.
An unrelated change, such as creating an unused address object or editing another application, leaves the receipt valid; a change to anything in that dependency voids it, and a receipt whose dependency cannot be proved unchanged is refused.
Missing or invalid receipts return 428; regular dashboard requests retain session/CSRF authorization.
A missing receipt carries code `receipt_required` and a stale, expired, used or mismatched one carries `receipt_stale`, both naming the `simulation_id` field.
A proposal stages the same `simulate_rule_impact` result without consuming a receipt; approving it simulates the stored operation again against the present configuration and requires a second decision when the result or configuration changed.

## Simulation coverage and withheld receipts

`judged_requests` is the number of sampled access-log requests the simulation could decide, and `judged_share` is that count divided by `sampled_requests`, rounded to three decimals (omitted when no requests were sampled).
`unknown_reasons` lists why sampled requests could not be judged, highest count first, with one stable reason per count: `application_access_identity_unknown`, `client_address_invalid`, `temporary_block_uncertain`, `emergency_rule_uncertain`, `live_protection_state_not_reconstructable`, `managed_signatures_not_reconstructable`, `uncaptured_facts` or `application_not_routed`.
When more than half of the sampled requests are unknown and no `test_payloads` were sent, the warnings list adds a low-coverage warning naming both counts.
A simulation without a receipt reports `receipt_withheld` with `code` `no_evaluable_evidence` when nothing could be judged, or `failed_tests` when one or more expected outcomes did not hold, plus `failed_test_indexes` naming the 0-based test positions that did not pass.
Each `test_results` entry carries the test's 0-based `index`, its optional `name` when the payload sent one, its `outcome` next to the `expected` value, `passed`, `rule_ids`, `evaluable` and the `explanation`.
A test payload's optional `name` is at most 128 bytes and is echoed in its result, so an agent can match a failed result to the check it sent.
A simulation accepts at most 100 `test_payloads`; each body is capped separately at 64 KiB, and every management and MCP request body is capped at 2 MiB, so at 100 tests the bodies fit one request only at about 20 KiB each on average and an oversized batch is refused as an oversized request before validation.
A `block` decided by managed signatures carries `suggested_exception` in the same explanation object: `{rule_ids, path_prefix?, parameters?}` in the exact scoped-exclusion input shape, naming the matched detection rules and the request path and argument names (never values) that would allow the request.
A failed test result's explanation therefore says which rule matched, the matched request field and the narrowest exception to try next; a block from another layer carries no scoped-exclusion suggestion.
`applications` lists one entry per application the simulation evaluated or the candidate changed, with `site_id`, `name`, `sampled_requests`, `judged_requests`, `previously_allowed`, `newly_blocked`, `newly_unblocked`, `unknown`, `tests_passed` and `tests_failed`, so a multi-application temporary block reports each application's affected ordinary traffic.
`expires_at` is present only when a receipt was issued and is omitted otherwise; `simulation_id` is omitted the same way.
Refusals from the simulation tool, the policy save and the policy edit endpoints carry a stable code and field path as documented in [refusals](30-refusals.md).
A `test_payloads` entry may carry `websocket_message` (one client-to-server WebSocket text message, at most 64 KiB, with a GET handshake and no `body` or `response`) instead of a request body, with an optional `scheme` (`http` or `https`, default `https`): the simulation evaluates the candidate policy's WebSocket control (handshake allow and origin, message-size limit) and message check (cheap first check, managed signatures, custom rules, scoped exceptions, effective mode), with `websocket` and `websocket_message` explanation layers.
The test does not run the handshake's other request layers (temporary blocks, network protection, bot policy, custom rules on the handshake, method policy, API contract, managed request inspection, client risk), so test those with a plain request payload. An `Origin` header is compared with the payload's `scheme` for the same-origin rule, or with an `allowed_origins` entry.

See [simulation inputs, coverage and workflow](../agent-access.md#required-simulation-before-live-protection-changes) and [agent proposals](../agent-access.md#human-approval-for-agent-changes).

