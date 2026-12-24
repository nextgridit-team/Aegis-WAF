---
category: Fixed
title: the race suite's config-backup tests no longer time out at login
---

- **A configurable bcrypt cost for tests.** The `Config` gains `BcryptCost` (zero = the production default 12, unchanged for every deployment); the integration tests set the cheapest sound cost because a race-enabled build on a small runner measures a cost-12 hash pair at ~2.1 seconds — past the test clients' timeout while the package runs in parallel. No production timeout or hash cost changed; the unknown-username timing dummy keeps the production cost.
