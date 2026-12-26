---
category: Fixed
title: Rule expiry integration test no longer depends on machine speed
---
- **The rule expiry integration test controls the clock instead of waiting on wall time.** The test gave a rule an expiry 200 milliseconds ahead and expected a request sent after two database refreshes, a replica database close and a version bump to still be blocked, so a slow machine running the race detector could see the rule expire first. The rule now gets an hour-long expiry and the test sets a clock seam on the replica so the blocking request is evaluated one minute before that expiry and the second request one second after it. Both checks still run with the replica's database closed: the cached rule blocks without a database, and it stops blocking after its expiry without a refresh. Production leaves the clock unset and compares rule expiry against the request arrival time as before.
