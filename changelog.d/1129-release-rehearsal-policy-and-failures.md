---
category: Fixed
title: Release rehearsal protection works with the default policy and reports failures
---
- **Protection step passes with the default policy.** The rehearsal creates its fixture application with no assigned policy (`initial_policy_id: 0`), so its standalone header rule still blocks and allows as the check expects. A new application otherwise receives the built-in Observe baseline, which replaces standalone rule activation.
- **A failed step shows its cause.** The rehearsal prints the failing command's error output and the last log lines of the containers in that step's Compose project, and a readiness timeout includes the last error it saw.
- **Missing images are fetched.** The candidate and previous images are pulled when their pinned references are not present locally.
- **Procedure updated.** `docs/operator-verification.md` describes the changed protection step, failure output and image fetching, and records procedure version 4.
- **Tests added.** Standalone Python self-tests and their Go wrapper cover the initial policy value, failure output with container log tails, and pulling only missing images.
