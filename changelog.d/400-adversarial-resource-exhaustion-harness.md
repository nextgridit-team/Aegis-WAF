---
category: Added
title: Adversarial resource-exhaustion harness and resource-limit reference
---
- **New harness.** `tests/resource-exhaustion.py` runs connection-, parser-, detection- and state-level attacks against an isolated Compose stack (its own network and loopback ports, documentation hostnames and IP ranges only). For each attack it records the limit that stopped it (or none), peak memory, CPU, goroutines and file descriptors, concurrent legitimate-client latency, and whether the request failed closed or reached the upstream. `--short` runs in about three minutes for CI; the default long mode observes the read and idle timeouts and the 100,000-entry state caps. `make resource-test` runs the short mode.
- **Limits documented.** The new [resource limits](docs/resource-limits.md) page lists every per-request, per-client and per-replica bound, its default and how to change it, from listener timeouts and inspection ceilings through rule-engine and state-table caps to management and logging bounds.
