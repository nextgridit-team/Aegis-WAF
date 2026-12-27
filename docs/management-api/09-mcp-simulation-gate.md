## MCP simulation safety gate

MCP protection mutations require `simulate_rule_impact` followed by the exact operation with its `simulation_id`.
Receipts are single-use, expire after two minutes and bind the issuing key, candidate and the configuration the simulated result depended on: the stored routing, headers, protection settings, policies, rule library, feeds, resolved address objects and groups, declarations, access settings and API contracts of the applications it evaluated or the change touches, plus the shared rule catalogue, detection pack, signature set and identity provider inputs, plus the enabled-site routing table, geolocation database and rate-state settings.
An unrelated change, such as creating an unused address object or editing another application, leaves the receipt valid; a change to anything in that dependency voids it, and a receipt whose dependency cannot be proved unchanged is refused.
Missing or invalid receipts return 428; regular dashboard requests retain session/CSRF authorization.
A proposal stages the same `simulate_rule_impact` result without consuming a receipt; approving it simulates the stored operation again against the present configuration and requires a second decision when the result or configuration changed.
See [simulation inputs, coverage and workflow](../agent-access.md#required-simulation-before-live-protection-changes) and [agent proposals](../agent-access.md#human-approval-for-agent-changes).

