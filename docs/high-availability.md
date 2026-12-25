# High-availability reference deployment

The default Compose deployment runs one Aegis replica and one PostgreSQL instance, so a single gateway host and a single database sit in the path of every protected application. The application already supports more than one replica ([architecture](architecture.md)); this guide turns that into a supported reference topology with a defined database recovery approach and a rehearsed runbook: which failures keep traffic flowing, which features degrade and how, the recovery procedure for each, and the measured results of a rehearsal of every scenario.

This is not a bundled high-availability database. Aegis supplies the replicas and the tested runbook; PostgreSQL availability is your PostgreSQL deployment's job.

## Reference topology

```mermaid
flowchart TB
    clients["Application clients"] --> lb["TCP load balancer :80 / :443<br/>health check: /readyz on :9090<br/>PROXY protocol v2"]
    lb --> app_a["Aegis replica a"]
    lb --> app_b["Aegis replica b"]
    app_a <--> db[("PostgreSQL · authoritative")]
    app_b <--> db
    app_a <--> redis[("Redis / Dragonfly · optional shared counters")]
    app_b <--> redis
    admin["Administrator browser · HTTPS"] -. "Separate management listener per replica" .-> app_a
```

- **Two or more Aegis replicas.** The same complete image, one database URL, encryption key and key identifier, and bootstrap secret. Sessions, certificates, policies, locks and logs stay in PostgreSQL, so no sticky sessions are needed.
- **An external TCP load balancer** in pass-through mode. Aegis terminates TLS and keeps the ClientHello, so client TLS fingerprinting stays intact. Public HTTP (port 80, for redirects and HTTP-01) and public HTTPS (port 443) both forward to the replicas' listeners.
- **PostgreSQL** as the single authoritative store, reached through a stable endpoint. The reference Compose file still runs one PostgreSQL container; the [recovery approach](#postgresql-recovery-approach) below describes the supported HA database arrangements and the failover procedure.
- **Redis or Dragonfly** when flood and bot-frequency budgets must be consistent across replicas. Without it, budgets are per replica. PostgreSQL keeps all configuration and protection definitions either way ([shared counters](shared-rate-state.md)).
- **Management stays separate.** Each replica publishes its management listener on its own loopback port (9091 and 9092 in the reference file); never route port 9090 through the public balancer. Remote management follows the [existing HTTPS paths](deployment.md#remote-https-management).

The reference files in the repository are `compose.ha.yaml` (two replicas, the balancer, and the single-replica service parked in a profile so a plain `up` cannot start it beside them) and `deploy/haproxy.cfg` (an example HAProxy TCP configuration). The balancer reads its configuration as an unprivileged user, so keep that file readable by other users (`chmod 644 deploy/haproxy.cfg` when your umask hides it). Any TCP load balancer that satisfies the requirements below works the same way.

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
docker compose -f compose.yaml -f compose.redis.yaml -f compose.ha.yaml up -d --wait
```

Then, on the management listener of either replica:

1. Complete first-run setup; the first administrator is shared by both replicas.
2. In **System → Rate-limit state**, choose Redis / Dragonfly, enter `redis:6379`, test and save. Both replicas load the shared counters within about two seconds.
3. For each application behind the balancer, add the balancer's address to **Trusted proxy CIDRs** (Client identity) so the connection's PROXY protocol claim is trusted.

### Load balancer requirements

These follow from the rehearsal; each one has evidence in the [recorded rehearsal](#recorded-rehearsal).

- **Health-check `GET /readyz` on the management port and require HTTP 200.** A TCP-only check is not enough. A restarted replica without a loaded configuration is alive and accepts TCP connections on its public listener, while its TLS handshake fails because it has no certificate to serve (the rehearsal's public-listener probe sends a PROXY protocol v2 header as the balancer does and measures `tcp=connected`, `tls=failed` on the unready replica against `tls=ok` on the ready survivor); a TCP health check would keep sending traffic to a replica that cannot serve it. The example configuration checks `http://<replica>:9090/readyz` with `inter 1s fall 2 rise 1`.
- **Pass TLS through; do not terminate it on the balancer.** Terminating TLS on the balancer replaces every client's TLS fingerprint with the balancer's and removes Aegis's view of the ClientHello ([client TLS fingerprinting](headers-and-cidrs.md#client-tls-fingerprinting-opt-in)). If you must terminate TLS in front instead, follow the HTTP-header identity pattern in [client identity](headers-and-cidrs.md) and accept that fingerprinting is unavailable.
- **Send a PROXY protocol v2 header and trust the balancer's address.** Run the replicas with `PROXY_PROTOCOL=true` (the reference overlay sets it) so both public listeners require and read the header before TLS, and list the balancer's address in each application's **Trusted proxy CIDRs**. Without the header every client resolves to the balancer's address and the per-client flood budget becomes one shared bucket for all visitors. The rehearsal confirmed a client address resolved from the trusted claim, not the balancer's address.
- **Re-resolve replica addresses while running.** A restarted container can come back on a different address on the Compose network (in the rehearsal `app_b` moved from `172.30.1.6` to `172.30.1.3`). A balancer whose server record is pinned to the old address keeps checking a dead address: the replica is up and ready but never returns to rotation. The example HAProxy configuration uses Docker's embedded DNS (`resolvers docker`, `127.0.0.11`) and `init-addr last,libc,none`; give any other balancer a resolvable name or a dynamic backend list.
- **Retry a failed connection on another replica.** The example sets `retries 2` and `option redispatch`, so a request that lands on a replica that just died is re-sent to a live one. A balancer without retry may show a brief failure window when a replica dies.

The example configuration also serves HAProxy's stats page on its private port 8404, which the overlay does not publish; an operator can read server health and rotation from inside the network with `docker compose exec lb wget -qO- 'http://127.0.0.1:8404/;csv'`.

## PostgreSQL recovery approach

PostgreSQL is authoritative for configuration, sessions, sealed secrets and coordination, so its availability is the bound on management, sign-in, HTTP-01 plus ACME work and cold-started replicas. Running replicas keep serving from memory while it is down, which is what the recovery approach has to carry.

Use either arrangement, both of which keep the same connection string for the replicas:

- **A managed PostgreSQL service** with automatic failover: point `DATABASE_URL` (or `DATABASE_URL_FILE`) at the managed endpoint. The provider promotes and re-points; Aegis reconnects and resumes on the next refresh.
- **A primary with a streaming standby** and a documented manual promotion. The steps are:
  1. Keep the replicas pointed at a stable endpoint (a DNS name or the virtual address the primary takes over), not at one host's address.
  2. Confirm the standby has caught up (`pg_last_wal_receive_lsn()` / `pg_last_wal_replay_lsn()` on the standby; your replication tooling's lag metric).
  3. Promote the standby (`pg_ctl promote`, or `SELECT pg_promote(true)`), then move the endpoint to it. Replication is one-directional from then on until the old primary is rebuilt as a standby.
  4. Watch the replicas recover: authenticated `GET /api/status` answers again, and each replica with an unready cold start returns `200` on `/readyz`. No replica restart is needed; each replica reconnects on its refresh cycle.
  5. Restore archives and re-enable the old primary later as a standby.

Constraints that apply to any arrangement:

- Advisory locks require direct or session-pooled connections; transaction pooling is not supported. Each replica opens up to 20 database connections, so size PostgreSQL for the replica count.
- Keep replica clocks synchronized for certificate and rule expiry checks.
- A database failover can lose the transactions that were not yet replicated. That window is your PostgreSQL arrangement's recovery point objective, not something Aegis can narrow.
- Restoring from a backup needs the deployment's encryption key together with the dump ([backups and recovery](deployment.md#backups-and-recovery)).

## Failure behavior and runbook

Traffic keeps flowing on the surviving capacity in every scenario below; what changes is which supporting features answer and how a replica returns to service. "Measured" refers to the [recorded rehearsal](#recorded-rehearsal).

| Failure                                          | Traffic to protected applications                                                                                                                                                                                                                         | Readiness and administration                                                                                                                                                                       | Logging                                                                                                                                                                  | Recovery                                                                                                                                                         |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One Aegis replica stops or crashes               | Continues on the remaining replicas; measured 21/21 HTTP 200 at 10 requests/s with no failed request.                                                                                                                                                     | Survivor stays `readyz` 200; the down replica answers nothing. A change saved during the outage propagates to the survivor in under a second and reaches a restarted replica on its first refresh. | Events still queued in the killed process are lost (1 of 21 at 10 requests/s in this run, up to one flush interval); everything else is stored and emitted to stdout.    | Start the replica (`docker compose start app_a`); measured ready in 0.57 s, back in rotation 1.7 s after start.                                                   |
| PostgreSQL unavailable                           | Continues from the last loaded snapshot: routes, TLS certificates, rules and policies; certificate and rule expiry are still enforced. Measured 120/120 HTTP 200.                                                                                         | Both replicas stay `readyz` 200. Sign-in, configuration reads and writes, HTTP-01 lookup and ACME work answer 503 (about 11 s of connect wait before the answer).                                  | Dashboard history for requests served during the outage is lost (108 of 120 measured), counted under `database_unavailable`; all 120 still reached stdout.              | Restore PostgreSQL (or promote the standby and re-point the endpoint). Measured: administration answers again 9.1 s after the database start; no traffic impact. |
| A replica restarts during a PostgreSQL outage    | Continues on the surviving replicas. Measured 90/90 HTTP 200 while one of two replicas restarted.                                                                                                                                                         | The restarted replica is alive (`livez` 200) and unready (`readyz` 503) until the database returns; a TCP-only health check would still see its public listener accept connections.                | Its restarted process serves nothing until the database returns; requests answered by the survivor are logged as in a database outage (33 of 90 measured missing from dashboard history, 90/90 in stdout).                                                                                                | When PostgreSQL returns the replica becomes ready by itself: measured 9.1 s after the database start.                                                            |
| Redis or Dragonfly unavailable (shared counters) | Applications with an enforcing shared control (flood or bot-frequency budgets, client-risk enforce) answer 503, fail-closed with no fallback to local counters. Applications without one continue; measured 25/25 HTTP 200 on the unaffected application. | `readyz` stays 200 and administration works; the failures are visible as `rate_state_unavailable` signals and the `backend_failures` counter in `GET /api/rate-state`.                             | Unaffected: measured 78/78 stored and emitted.                                                                                                                           | Start or repair the store; measured first allowed request 0.7 s after the store start, 16 of 79 requests in the restart window saw 503.                         |
| Every replica restarts while PostgreSQL is down  | Nothing is served: no replica has a loaded configuration. This is the cold-start case of the single-replica deployment.                                                                                                                                   | All replicas stay unready; its public listener accepts TCP but cannot complete a TLS handshake.                                                                                                    | Nothing served, nothing logged.                                                                                                                                          | Restore PostgreSQL; replicas become ready as measured above. The optional [sealed recovery cache](snapshot-cache.md) bounds this case when configured.           |

Operational notes:

- **Shared counters fail closed by design.** A flood or bot-frequency budget that cannot be evaluated cannot be enforced; returning 503 refuses the request rather than admitting it unmetered. This is the documented behavior in [shared counters](shared-rate-state.md); deciding whether that trade-off is right for an application is a policy choice made on the application, not a limiter default. Observe-mode policies record `rate_state_unavailable` and continue.
- **Access logging without a spool is best-effort for dashboard history.** A PostgreSQL outage loses the dashboard copy of the requests served while it lasts; the stdout stream (already emitted before the database write) and a collector pointing at it keep the record. Setting `ACCESS_SPOOL_DIR` on a local disk makes flushed batches durable across database outages and restarts ([delivery and failure behavior](logging.md#delivery-and-failure-behavior)); the reference Compose files do not enable it, so the rehearsal measured the default behavior.
- **Process start time after a restart** includes the graceful drain of the old process: measured 8.8 s from `docker restart` to `livez` 200 while the database was down, because `docker restart` waits for the old process to stop (up to the 25 s stop grace period) before starting the replacement. A crash skips the drain; a `SIGKILL`ed replica was ready 0.57 s after `docker start`.
- **No PostgreSQL, no failover automation.** Aegis does not promote standbys, re-point connection strings or fence a split brain; those are the database deployment's controls.
- **Scope limits stay.** Redis Cluster/Sentinel discovery, durable counter recovery and transaction pooling are unsupported; see [shared counters](shared-rate-state.md) and [limitations](limitations.md).

## Rehearsal harness

`tests/ha-rehearsal.py` runs the whole sequence against an isolated Compose project — the reference topology from `compose.ha.yaml`, two replicas behind HAProxy, one PostgreSQL, one Redis and a fixture origin — using only `*.example` hostnames, loopback-published random ports and an explicit private network subnet. It removes every container, network and volume it creates. With every image already on the host it contacts no external address; the harness checks for the Aegis image and the two fixture images (`python:3.13-alpine` for the origin, `haproxy:3.2-alpine` for the balancer) before it starts and names any that are missing. The PostgreSQL and Redis images are pulled by Compose if absent.

```sh
docker build -t aegis-waf:ha-rehearsal .
docker pull python:3.13-alpine haproxy:3.2-alpine
python3 tests/ha-rehearsal.py --report /tmp/aegis-ha-rehearsal.json
```

`--image` selects an already-present image (default `aegis-waf:ha-rehearsal`); `--report` writes every check and measurement as JSON. The run takes about two minutes and exits non-zero if any check fails. Each scenario records traffic impact (requests and status counts), readiness (`/livez`, `/readyz`), configuration staleness (loaded version convergence), logging loss (request ids found in PostgreSQL and in container stdout) and recovery time.

## Recorded rehearsal

One full run against a local image build of this repository, with HAProxy 3.2.29-alpine, PostgreSQL 18-alpine, Redis 8-alpine and a python:3.13-alpine fixture origin on one Linux/amd64 Docker host:

| Field            | Value                                                                                     |
| ---------------- | ----------------------------------------------------------------------------------------- |
| Image            | `aegis-waf:ha-rehearsal`, built locally with `docker build` from this branch (no application code change) |
| Run window (UTC) | `2026-12-25T04:44:31Z` – `2026-12-25T04:46:41Z`                                           |
| Checks           | 32 passed, 0 failed                                                                       |
| Workload         | HTTPS `GET /` through the balancer at 10 requests/s, one fixture origin, two applications |
| Certificate      | Self-signed P-256 fixture certificate for `ha.example.com` and `ha-plain.example.com`     |
| Report           | `--report` path of your run (JSON with every check and measurement)                       |

| Scenario                         | Measured result                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Baseline                         | Both replicas ready 12.8 s after `compose up`; 20/20 HTTP 200, split 10/10 across replicas; configuration change loaded in 0.3–1.3 s on each replica; shared-counter settings loaded on both replicas in 2.0 s; client address resolved from the trusted balancer claim; flood burst (2/s, burst 5) answered 5 × 200 then 3 × 429.                                       |
| Kill one replica (`SIGKILL`)     | 21/21 requests HTTP 200, 0 failed; survivor ready throughout; change propagated to the survivor in 0.77 s; restart ready in 0.57 s, configuration current 0.57 s, serving through the balancer 1.7 s after start; 20/21 events stored and emitted, the one queued in the killed process lost.                                                                            |
| Interrupt PostgreSQL             | 120/120 HTTP 200, 0 failed; `readyz` and `livez` 200 on both replicas; `/api/sites`, sign-in and a configuration write answered 503 (about 11 s of connect wait); cached flood burst still answered 5 × 200 and 3 × 429; 108 of 120 events missing from dashboard history (87 `database_unavailable`, 0 `queue_full`), 120/120 in stdout.                           |
| Restart a replica during outage  | 90/90 requests HTTP 200 on the survivor; restarted replica `livez` 200 at 8.8 s and `readyz` 503; public listener TCP-connected with a failed TLS handshake, while the same probe against the ready survivor completed the handshake; replica's network address changed from `172.30.1.6` to `172.30.1.3`; 33 of 90 events missing from dashboard history, 90/90 in stdout. |
| Restore PostgreSQL               | 100/100 HTTP 200 through the restore; administration answered 9.1 s after the database start; cold-started replica ready and current at 9.09 s, serving at 9.11 s; configuration propagation after restore 0.3 s on both replicas.                                                                                                                                          |
| Redis unavailable, shared limits | After the store stopped, every request to the enforcing application answered 503 (58/58 in the window); `readyz` 200 and administration 200; unaffected application 25/25 HTTP 200; logging 78/78 stored; `backend_failures` 16 and 16; first allowed request 0.7 s after the store restart, 16 of 79 restart-window requests saw 503.                                 |

The rehearsal found no case where behavior promised by the documentation failed. It did show that the reference load-balancer configuration needs HTTP readiness checks and DNS re-resolution for restarted replicas, as described under [load balancer requirements](#load-balancer-requirements).

## Held decisions

Recorded for the owner; the guide does not decide them.

1. Whether the reference Compose topology should enable the access spool by default for HA deployments, or leave dashboard-history loss during a database outage as the measured default with the spool as the documented mitigation.
2. Whether the fleet should adopt a managed PostgreSQL service for the production reference instead of the manual streaming-standby promotion described here, and who runs the failover drill.

## Related guides

[Deployment and operations](deployment.md) · [Architecture](architecture.md) · [Shared counters](shared-rate-state.md) · [Sealed recovery cache](snapshot-cache.md) · [Logging and delivery](logging.md) · [Release gate rehearsal](operator-verification.md)
