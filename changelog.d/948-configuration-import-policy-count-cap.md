---
category: Fixed
title: Configuration import creates custom policies without a policy-count cap
---

- **Import matches policy creation.** Configuration import no longer refuses a custom policy create once 50 custom policies exist; it creates the policy like `POST /api/policies`, whose cap was removed in #236. The import still applies every policy validation check before writing.
- **Documentation.** The policy API reference and agent-access guide no longer state a policy-count cap.
