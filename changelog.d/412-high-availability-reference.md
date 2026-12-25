---
category: Added
title: High-availability reference deployment and rehearsed failure runbook
---

- **A supported multi-replica topology.** `compose.ha.yaml` and `deploy/haproxy.cfg` run two Aegis replicas behind a TCP pass-through load balancer with HTTP `/readyz` health checks, PROXY protocol v2, the optional Redis counters and one PostgreSQL instance. `docs/high-availability.md` describes the load-balancer requirements, a PostgreSQL recovery approach (managed failover or streaming-standby promotion) and the runbook for each failure.
- **Rehearsed measurements.** `tests/ha-rehearsal.py` runs the failure scenarios against an isolated Compose project — killing one replica, interrupting PostgreSQL, restarting a replica while the database is down, restoring PostgreSQL and stopping Redis with shared enforcement on — and records traffic impact, readiness, configuration staleness, logging loss and recovery time. The recorded run passed 31 checks with no traffic failures in any scenario; a database outage loses dashboard access-log history for requests served during it (all still reach stdout), and a replica restarted while the database is down stays unready while its public listener accepts TCP connections, so the balancer must health-check `/readyz`.
