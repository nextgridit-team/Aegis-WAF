---
category: Changed
title: The agent endpoint gives each key its own request share and waits briefly before refusing
---
- **Per-key request share.** Each replica admits up to 64 concurrent MCP requests with at most 24 per key, and up to 16 authorization checks at a time, so one busy agent cannot occupy the endpoint for the others. Simulation runs keep their own limit of two per replica.
- **Bounded wait with a retry hint.** A request that finds its key's share, the replica total or the authorization checks full waits up to two seconds for a slot, then receives HTTP 429 with `Retry-After: 1`. Twenty parallel small reads from one key now succeed.
- **Limits documented.** [Agent access](docs/agent-access.md) and [resource limits](docs/resource-limits.md) state the new per-key, per-replica and authorization bounds.
