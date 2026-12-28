---
category: Security
title: A second canary start answers with the documented conflict
---
- **Starting a canary on a policy that already has an open canary window is answered with the documented 409 refusal naming the running canary.** Console, API and agent proposal callers receive the conflict reason for the policy they are editing, in line with the canary lifecycle documentation.
