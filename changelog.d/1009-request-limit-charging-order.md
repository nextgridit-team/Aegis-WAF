---
category: Security
title: Request limits are counted narrowest budget first
---
- **Counting order.** A request is counted against the application-wide limits only after the client's own limits allow it, and the same order applies to the fingerprint and site-wide endpoint limits: the first budget that refuses a request stops every broader budget from being charged for it. A budget the request never reached reports no signal. Observe counts exactly like Block, and the shared Redis/Dragonfly backend applies the order in the same single atomic step, with unchanged key names and stored format, so replicas can be upgraded one at a time.
