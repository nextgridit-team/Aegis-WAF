---
category: Changed
title: Dashboard access, scopes and agent-change clarity
---
- **Who gets which policy.** The application page groups its assigned policies by client scope and shows, for each scope, the effective component modes and the detection-rule exclusions its policies carry: whole-rule exclusions for every client and scoped exclusions with their path, parameters and client ranges. One panel answers which policy applies to a client scope and what it lets through.
- **Audit trail links to policy history.** An administrative audit row for a policy change links to that policy's history dialog, and an agent key's `agent-key:<id>` actor shows the key name with the key id in a tooltip. Policy history names the key the same way.
- **Agent keys.** The keys table shows the key's state (Active, Expired or Revoked) in its Status column and keeps Revoke as a separate row action for active keys. The MCP endpoint names the address the console is served on and says plainly when that address is loopback-only plain HTTP.
- **Naming pass.** User-facing labels now say Detection rules, Bypass list, Who gets which policy and Audit & requests; the endpoint type helper is one sentence with a Details link into the built-in help. Help topics and the glossary follow the new names. API and MCP contracts are unchanged.
