---
category: Security
title: Tighten-only policy saves compare the whole policy
---
- **A tighten-only key now saves a policy as a whole.** Every policy save from a tighten-only key is compared against the stored policy as one unit: settings outside the managed signature block — the policy's name and description, its community protections and every other field — must arrive exactly as stored, and the stored policy is resolved through the same normalization the incoming save passes, so unchanged saves and permitted tightenings of the built-in policies with community protections are accepted (#606). Scoped exclusions the policy already carries may be kept or shortened; a scope that is new to the policy still needs an expiry inside the key's cap.
