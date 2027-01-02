---
category: Security
title: Attached rules hold the agent-key boundary
---
- **A key that may only strengthen protection is now refused when a rule change would rewrite a rule another actor attached as an emergency entry.** While such an entry is active or permanent, the rule edit, rollback, inline policy-save change and spec-changing activation routes all answer with the tighten-only boundary, and the entry keeps enforcing the stored specification. Keys without the boundary, administrators and a key that created the entry itself keep their editing freedom, and an activation that repeats the stored specification stays allowed.
