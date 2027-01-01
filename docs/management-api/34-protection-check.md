## Built-in protection check

`POST /api/protection-check` runs a maintained set of harmless attack samples and ordinary requests against one application's effective policy, without sending anything to the application, and reports which attacks the policy caught or missed and which ordinary requests it stopped or challenged.
MCP exposes the same call as `check_protection` with an `input` object; `management_operation` reaches the route directly; the required MCP scope is `read`, and a scoped key or administrator needs the application in its application scope.

The body is `{"site_id": <application id>}`.
A missing or non-positive `site_id` is refused with `missing_field` naming `site_id`; an application that does not exist answers 404 with `not_found`, and an application the present configuration does not route for the check answers 409 with `precondition_failed`.
A check at capacity answers 429 with `busy`; each check is bounded by the same explanation budget and concurrency as `explain_request`.

Every sample is evaluated offline by the same layer evaluators and synthetic state the `simulate_rule_impact` test payloads use, as client address `198.51.100.1` on the application's routed hostname; nothing reaches the application, no access row or metric is stored, and no live rate, bot, client-risk or connection state is consumed or changed.
The maintained sample set carries classic attack shapes (SQL injection, cross-site scripting, path traversal, command injection, file inclusion, server-side request forgery, remote code execution, template injection and XML external entities) and ordinary browser, form and JSON requests, each with the same ordinary browser headers so a catch comes from the attack and not from a missing header.

The response carries `site_id`, `application`, `host`, `samples` (`attacks`, `ordinary`, `caught`, `missed`, `false_alarms`), the `caught`, `missed` and `false_alarms` findings, and optional `warnings`.
`caught`, `missed` and `false_alarms` are always arrays:

- An attack sample is `caught` when its decision is `block` and `missed` otherwise (for example under an Observe policy or a policy with no managed signatures).
- An ordinary request passes when its decision is `allow`; a decision of `block` or `challenge` is listed under `false_alarms`.
- Each finding carries the sample's `name`, `category`, `method` and `path`, its `decision`, the deciding `layer` and the matched `rule_ids`.

All finding text is the server's maintained sample text and counts; no traffic data appears in the answer.
`warnings` names an application that is disabled, one with no policy assigned so only its local protection settings applied, and one whose policies have no scope covering the check client address `198.51.100.1`.
Because nothing is changed or stored, the call needs no simulation receipt; compare the counts before and after a policy or protection change.
