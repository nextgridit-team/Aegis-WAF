# Flood test and capacity

[Resource limits](resource-limits.md) lists every bound Aegis enforces. This
page records what the flood test measures, what one Aegis replica handled on
the measured machine, and what belongs elsewhere.

## Short answer

On the measured machine (32 CPUs, 124.9 GiB memory, one Aegis container limited
to 2 GiB) Aegis stayed healthy while floods of up to about 360 requests per
second ran against one of two applications, and a mixed flood added 60 slow
connections. With flood control set to 20 requests per second per client
(burst 60) and 120 requests per second per application (burst 240):

- A single-address flood of 100 requests per second was cut to the allowed
  client budget, and every visitor of the attacked application got through
  (worst p95 wait 9.4 ms in the full run, 28.8 ms in the short run).
- Distributed floods above the application-wide budget (20 addresses at 18
  requests/s each, 360 requests/s total; and 8 addresses at 40 requests/s
  each, 320 requests/s total) protected the upstream by answering 429 Too
  Many Requests once the application-wide bucket was empty. Visitors of the
  attacked application still got through 38–92% of the time depending on the
  scenario; visitors of the other application got through 100% of the time and
  noticed nothing.
- A mixed flood of cheap requests, costly six-layer Base64 inspection requests
  and 40 slow-header plus 20 partial-TLS connections kept other-application
  visitors at 100% and attacked-application visitors at 85%, with no server
  errors, crashes or lost logs.
- No canary-marked request reached the upstream; every canary was answered 403
  or rate-limited with 429.

Peak memory was 199.7 MiB in the full run (204.8 MiB in the short run), well
under the 1024 MiB goal and the 2048 MiB container limit. Peak CPU averaged
1.03 cores over a scenario (4.71 cores in the worst sample interval, mostly
the client-side and slow-connection work of the mixed flood), recovery took at
most 0.31 s, no access-log entry was lost, and the dashboard, management API
and MCP had no failed probes and worst p95 waits of 35.5 ms, 19.0 ms and
49.8 ms.

A full internet line cannot be absorbed by one Aegis replica on this machine.
A flood larger than the machine's network bandwidth, packet rate or connection
table must be handled in front of Aegis, for example by a scrubbing service, a
CDN, provider-level DDoS protection or edge rate limiting; a full internet
line can only be solved in front of Aegis. Aegis then handles the
application-layer traffic and the flood budget that reaches it, and keeps other
applications behind the same replica working. The measured rates above show
the protection behaviour at one measured point, not the largest flood this
machine could survive or a capacity guarantee.

## What the harness runs

`tests/flood-test.py` extends the resource-exhaustion harness from #400. It
builds the local image, starts an isolated Compose project (PostgreSQL, an echo
upstream and one replica serving two applications) on random loopback ports,
and never contacts an outside target. Hostnames are under `example.com` and
client addresses come from the documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`).

Each scenario runs one of these floods against the attacked application:

- one address, over its per-client budget;
- many addresses that each stay under their own budget;
- many addresses that each exceed their own budget;
- a mixed flood of cheap requests, costly inspection requests (a six-layer
  Base64 decode chain) and slow connections (partial request headers and
  unfinished TLS handshakes).

The full matrix covers every combination of those three rate shapes with IPv4
and IPv6, HTTP and HTTPS, and kept-alive connections or a new connection per
request; the mixed flood adds both address families and both schemes. While
each flood runs, normal visitors use both the attacked application and the
other application, and Aegis probes the dashboard, the management API and one
MCP tool call. A CRS canary request is sent from a fresh address during every
flood; anything canary-marked reaching the upstream is a hard failure.

Every scenario records:

- visitors of both applications that got through and their wait times;
- attack attempts, achieved rate and response statuses;
- peak memory, CPU, goroutines, file descriptors and open TCP connections,
  with the metric sample count and any scrape error;
- database size and access-log row growth, plus lost access-log entries;
- recovery time after the flood ends (three consecutive 200 answers);
- dashboard, API and MCP failures and wait times;
- replica restarts, OOM kills and canary leaks.

## Capacity goals

The goals below were agreed after the first short measurement. They are the
values the harness grades every row against (`GOALS` in
`tests/flood_test_cases.py`).

| Goal | Value | Why |
| --- | --- | --- |
| Visitors of the other application | at least 99% get through, p95 at most 1000 ms | one application's flood must not affect another |
| Visitors of the attacked application under a one-address flood | at least 90% get through, p95 at most 1000 ms | a single noisy client must not block normal visitors |
| Visitors of the attacked application under a distributed flood | no 5xx and no transport errors | refusals must be explicit 429 answers, never failures |
| Control plane during every flood | no failed probes, p95 at most 2000 ms | a person or an agent must still be able to react |
| Peak memory | at most 1024 MiB | the container has a 2048 MiB limit; stay well below it |
| Lost access-log entries | 0 | evidence must not silently disappear under load |
| Recovery after the flood | at most 5 s | normal traffic returns quickly |
| Canary requests reaching the upstream | 0 | inspection keeps blocking attacks during the flood |

## Measured machine and settings

- Date: 2026-12-28.
- Machine: Linux, 32 CPUs, 124.9 GiB memory, shared with other host work during
  the runs.
- Source revision: product revision `082eed5ce57aced5ef75470df60bf36c97a430b3`;
  this change adds tests, documentation and the nightly workflow on top of it.
- App container memory limit: 2 GiB; PostgreSQL and one echo upstream in the
  same isolated Compose project.
- Policy: the bundled baseline protection in Block mode, with flood control
  enabled at 20 requests/s per client (burst 60) and 120 requests/s per
  application (burst 240), and the isolated project's network subnet trusted as
  the forwarding proxy. Client addresses are resolved from the trusted proxy's
  `X-Forwarded-For` header; the harness uses documentation IPv4 and IPv6
  ranges, and the TCP connections themselves go to the project's loopback
  published ports.
- Note on the numbers: absolute latency and CPU figures are one measurement on
  a busy shared host, not a capacity guarantee.

## Results

Full run (25 scenarios, 10-second floods, 0 findings, 0 hard failures, 0 goal
failures; `flood-report.json` carries every row):

| Flood shape | Scenarios | Attacked app visitors | Other app visitors | Achieved flood rate | Peak RSS | CPU cores (avg/peak) | Open connections | DB growth | Lost logs | Recovery | Verdict |
| --- | ---: | --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| One address | 8 | 100% got through, p95 at most 9.4 ms | 100%, p95 at most 7.6 ms | 100–101 req/s | 154.8 MiB | 0.21 / 0.60 | 28 | 1.3 MB (1,304 rows) | 0 | at most 0.29 s | 8/8 pass |
| Many addresses under their own limit | 8 | 63–92% got through (the rest got explicit 429s), p95 at most 24.3 ms | 100%, p95 at most 16.9 ms | 360–367 req/s | 188.0 MiB | 0.55 / 1.71 | 58 | 3.7 MB (3,913 rows) | 0 | at most 0.31 s | 8/8 pass |
| Many addresses over their own limit | 8 | 38–100% got through (the rest got explicit 429s), p95 at most 9.6 ms | 100%, p95 at most 13.1 ms | 319–323 req/s | 195.8 MiB | 0.51 / 1.21 | 65 | 3.2 MB (3,464 rows) | 0 | at most 0.31 s | 8/8 pass |
| Mixed (cheap, costly, slow) | 1 | 85% got through, p95 4.7 ms | 100%, p95 4.4 ms | 230 req/s plus 40 slow-header and 20 partial-TLS connections | 199.7 MiB | 1.03 / 4.71 | 106 | 2.4 MB (2,508 rows) | 0 | 0.21 s | 1/1 pass |

Across all 25 full-run scenarios: the dashboard probe had no failures and a
worst p95 of 35.5 ms, the management API 19.0 ms and MCP 49.8 ms; every canary
probe was answered 403 or 429 and none reached the upstream; no replica
restarted, crashed or was OOM-killed. Rows grouped by flood shape include both
IPv4 and IPv6, HTTP and HTTPS, and kept-alive connections and a new connection
per request.

Short run (7 scenarios covering every shape, address family, scheme and
connection mode, 5–6 second floods, 0 findings, 0 hard failures, 0 goal
failures): other-application visitors got through 100% of the time, the worst
attacked-application visitor p95 was 72.2 ms, peak memory was 204.8 MiB, no
logs were lost and recovery took at most 0.29 s.

## Running it

The short mode takes about a minute of flooding after the stack starts and is
what the nightly workflow runs:

```sh
make flood-test
# or
python3 tests/flood-test.py --short --out /tmp/flood-short
```

The default (long) mode runs the full 25-scenario matrix with 10-second floods:

```sh
python3 tests/flood-test.py --out /tmp/flood
```

Both modes write `flood-report.json` and `flood-report.md` into the `--out`
directory. They exit 1 when a scenario has a hard failure (replica crash,
restart or OOM kill, canary leak, or peak memory within 5% of the container
limit) or misses a capacity goal. A problem found this way becomes its own
issue; anything that would help an attacker is reported privately first, as
[SECURITY.md](../SECURITY.md) asks.

## Nightly short run

`.github/workflows/nightly-flood.yml` runs `python3 tests/flood-test.py
--short --no-build --image aegis-waf:flood-test` on `main` every night at
04:17 UTC, and on demand from the workflow page. It is not a required check
and blocks no merge or image publication; its reports and logs are kept as a
seven-day artifact.
