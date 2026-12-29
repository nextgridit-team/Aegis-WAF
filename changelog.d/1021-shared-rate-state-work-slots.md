---
category: Security
title: The shared rate-state backend bounds the work slots one client may hold
---
- **One client's concurrent operations no longer occupy every work slot.** Every rate decision and client-risk update against the shared Redis/Dragonfly backend reserves one of a replica's bounded work slots for the round trip. A single client identity (site plus resolved client address) now holds at most a quarter of those slots at once, across all paths that take one, so the remaining slots stay available to other clients' requests: while one client runs many operations at once, other clients' requests keep being evaluated against the backend instead of failing fast as busy. Operations beyond a client's bound fail exactly as the pool's own limit does — 503 for enforcing controls, a recorded signal otherwise.
