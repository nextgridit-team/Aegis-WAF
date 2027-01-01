---
category: Security
title: Rule changes hold the agent-key boundary
---
- **Keys that may only strengthen protection are now refused when a rule change would alter protection they do not own.** The refusal a rule edit already returns now covers the remaining rule operations, and a rule activation may no longer replace protection that is in effect with a weaker action or an earlier end, whatever enforcement path carries that protection. Activating a rule that is not in effect still works, and the boundary guards are pinned by a walk over the whole restricted write allowlist, so a route without its guard fails its test instead of passing silently.
