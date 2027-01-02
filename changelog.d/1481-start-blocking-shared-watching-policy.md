---
category: Added
title: Start blocking copies a shared watching policy when no blocking policy matches
---
- **Start blocking no longer fails for a shared watching policy.** When no blocking policy matches a shared watching policy, the one-click fix creates a copy of the watching policy raised to Block, named after the application (`<policy> for <application>`) and assigned to this application only; the shared policy and the other applications do not change. When a matching blocking policy exists, the application still moves to it, and a solely used watching policy still switches to Block.
- **The confirmation says what will happen.** Before the click, the Start blocking dialog names the existing policy the application moves to, or the new policy that will be created, and still lists the other applications sharing the watching policy.
- **Policies can be duplicated.** A **Duplicate** action in the policy list copies a policy to `<name> (copy)` with no applications so it can be edited or assigned without changing the original; `POST /api/policies/{id}/duplicate` does the same over the management API with the same write permission, revision check and audit entry as a policy save, and a tighten-only agent key is refused.
- **Unchanged inspection.** The copy carries the watching policy's settings with mode and managed-signature, community and native rule modes raised to Block; no rule or request-inspection code changes.
