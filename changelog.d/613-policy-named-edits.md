---
category: Added
title: Small named policy edits without resending the whole policy
---
- **Policy edits name only the change.** `POST /api/policies/{id}/edits` and the MCP `edit_policy` tool take the base revision and one edit — add or remove a scoped exclusion, set the policy mode, set the inbound or outbound managed threshold, or add or remove one rule in a group. The stored policy and its unchanged assignments are rebuilt and saved through the existing full-save code, so validation, permission checks, simulation receipts, tighten-only rules and the `policy.saved` audit apply unchanged and every untouched field keeps its stored value.
- **The answer is the new revision and changed fields only**, not the whole policy. A missing, zero or stale revision is refused with 409 before anything is stored.
