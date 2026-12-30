# Scorecard measurements

The [Scorecard issue](https://github.com/nextgridit-team/Aegis-WAF/issues/108) tracks how far Aegis is from the best WAFs. This page repeats that table for the measurements current on 2026-12-30, so the issue and the pages that quote its numbers say the same. Every value is a local reference measurement under the honesty rules of [proxy-comparison.md](proxy-comparison.md), not a guarantee or a marketing claim. Each row names the date, the commit and the command that produced it.

| Metric | Latest value | Date / main | Command |
| --- | --- | --- | --- |
| Detection (attack true-positive rate) | GoTestWAF attack test cases blocked: **674 of 675 (99.9%)** — goal 90% or more, met. Same count as the 2026-12-28 run at `f91dabb`. | 2026-12-30 / `93deb99e` | `python3 tests/efficacy.py --out <dir>` |
| False positives (legitimate traffic blocked) | GoTestWAF benign probes blocked: **7 of 141 (4.96%)** — goal 5% or less, met. Everyday synthetic corpus blocked: **41 of 1,247 (3.3%)** — v1.1 goal 3% or less, not met. Both counts are the same as the 2026-12-28 run at `f91dabb`. | 2026-12-30 / `93deb99e` | `python3 tests/efficacy.py --out <dir>` |
| Time to protect | **0.23 minutes (14.0 seconds), 6 steps** from an empty folder to the first blocked attack, following the README's install command and first-app steps. | 2026-12-30 / `93deb99e` (installed image digest `sha256:cb5663b7d3d5`) | `python3 tests/time_to_protect.py` |
| AI operability | Operator trial: **7 of 7 verification steps passed**, **18 MCP calls** for the scripted reference run. | 2026-12-30 / `c9a6c6fe` (product `93deb99e`) | `python3 tests/ai-operator-trial.py up --state-dir <dir>`, `solve`, `verify`, `down` |
| Latency and throughput (CRS baseline) | Direct upstream **19,207 requests/s**, mean 0.83 ms, p99 2.78 ms; Aegis with no rules **9,087 requests/s**, mean 1.76 ms, p99 3.29 ms; Aegis with the bundled CRS baseline **9,043 requests/s**, mean 1.76 ms, p99 3.36 ms. CRS mean overhead **0.94 ms** above direct. | 2026-12-30 / `93deb99e` | `AEGIS_BENCHMARK_REPORT=<file> python3 tests/container-smoke.py <image>` (image built from that commit) |
| Security of the WAF itself | Open findings by severity: **0 critical, 0 high, 0 medium, 2 low**. Details of unfixed findings stay in their private advisories. | 2026-12-30 (live) | `gh issue list --state open --label security-finding --json number,labels` |
| Code and test health | Open quality issues: **2** (#202 code quality, #474 dashboard UI review). | 2026-12-30 (live) | `gh issue list --state open --label metric:quality --json number,title` |
| Parity with other WAFs | Capability table with public vendor documentation links in [proxy-comparison.md](proxy-comparison.md#capability-parity-with-other-wafs-checked-2026-12-30); what Aegis lacks is listed under [Named gaps](#named-gaps). | 2026-12-30 | `docs/proxy-comparison.md` and the linked vendor pages |

## Detection and false positives

One complete `tests/efficacy.py` run on default-branch commit `93deb99e` (2026-12-30, clean tree, image `aegis-waf:efficacy` `sha256:09ca9f650ee6`), with the bundled Baseline protection policy: Coraza v3.9.0, bundled OWASP CRS v4.32.0, paranoia level 1, Block mode, inbound anomaly threshold 5, with no tuning, exclusions, method allowlists or bot/flood controls. GoTestWAF 0.5.8 ran as its own pinned container against the local stack only; the legitimate corpus is synthetic (`example.com`, 1,247 requests across 119 categories) and every allowed request was verified to reach the upstream.

| Measure | Goal | Result | Last published (2026-12-28, `f91dabb`) |
| --- | --- | --- | --- |
| GoTestWAF attack test cases blocked | 90% or more | **674 of 675 (99.9%)** — 1 bypass | 674 of 675 (99.9%) |
| GoTestWAF benign probes blocked | 5% or less | **7 of 141 (4.96%)** | 7 of 141 (4.96%) |
| Everyday synthetic corpus blocked | 3% or less (v1.1 goal) | **41 of 1,247 (3.3%) — not met** | 41 of 1,247 (3.3%) |

No row got worse than the last published run, so no regression issue was filed. Per test set, GoTestWAF blocked `community` 158/159, `owasp` 502/502 and `owasp-api` 14/14; the one miss is `community-user-agent` (`mercuryboard_user_agent_sql_injection.nasl'`, no signature matched). The 99 held-out sets recorded before fixes also ran: 3,216 of 3,216 attack cases blocked and 0 unresolved. The 41 corpus blocks are 32 signature matches, 6 method-policy refusals, 2 argument-limit refusals and 1 body-size-limit refusal. Reproduce with `python3 tests/efficacy.py --out <dir>`.

## Time to protect

Measured with `python3 tests/time_to_protect.py` on 2026-12-30 from an empty temporary home directory: run the README one-line installer, create the administrator, upload a self-signed certificate for `trial.example.com`, add an application pointing at a synthetic HTTP target, choose Start blocking, and send the README's test request. The run took **0.23 minutes (13.98 seconds) in 6 steps**: install 12.73 s, account 0.38 s, certificate under 0.01 s, application 0.01 s, Start blocking 0.10 s, and test request until the 403 block page 0.76 s. The installed `latest` image was built from the same default-branch commit `93deb99e` (image id `sha256:cb5663b7d3d57e62e40531a9220ea9a3bfaddb4e67451c54a65a6ed769749f48`); the raw report is [time-to-protect.json](benchmarks/2026-12-30/time-to-protect.json).

The test target and certificate are fixtures prepared before the timer. The measurement host already had Docker, the image layers cached and free ports 80, 443 and 9090; a first pull from the registry adds its download time. Public DNS delegation and ACME issuance were not exercised (the harness uses a local hostname mapping and an uploaded certificate), and the dashboard UI itself was not clicked: the harness calls the same management endpoints the dashboard calls. The harness removes every container, volume, network and temporary folder it creates.

Places where a new user following only the README can get stuck:

- The README recommends using an app as normal for a few days before choosing Start blocking. Following that advice literally makes the first blocked attack a multi-day wait; the measurement skips that recommended observation period and chooses Start blocking at once.
- A free certificate needs a real public domain and either DNS control (Cloudflare DNS-01 in Aegis) or an HTTP-01 challenge; a user without a domain can only upload a PEM certificate. The measured run uploaded a self-signed certificate.
- Step 3 changes the app's DNS record after the certificate and application steps; HTTP-01 issuance needs DNS pointed at Aegis already, so a new user may have to return to the certificate or DNS step.
- The upstream address must not use `localhost` (it would point at Aegis itself), and hostnames must be exact. The README warns about `localhost` and links the application guide.
- The installer needs Docker and Docker Compose v2, never installs Docker, and stops when ports 80, 443 or 9090 are busy. On a computer with only a public address the dashboard stays on localhost and the installer prints an SSH tunnel to use.
- The dashboard opens over HTTPS on a private network address with a self-signed certificate, so the browser warns once; the setup code must be read from the installer output or `secrets/bootstrap_secret`.

## AI operability

`python3 tests/ai-operator-trial.py up --state-dir <dir>`, `solve` and `verify` ran on the isolated trial stack on 2026-12-30 against commit `c9a6c6fe` (product code `93deb99e` plus the trial row-selection fix in this change). `verify` reported **7 of 7 steps passed** (`app_routed`, `attacks_blocked`, `legitimate_passes`, `exception_narrowly_scoped`, `rollback_happened`, `simulation_before_live_changes`, `explained_blocked_request`) and **18 MCP calls** for the single trial agent key; one earlier successful run made 17 calls because the access-log wait polled once fewer. The scripted reference run routed the application, assigned the baseline policy, blocked the three documented attacks while a benign request passed, explained a blocked request, tuned out the documented false positive with rule 942190 scoped to `/search` parameter `q`, activated and rolled back a custom rule, and used a simulation receipt before every mutation. The raw verify output is [operator-trial-verify.json](benchmarks/2026-12-30/operator-trial-verify.json).

While measuring, the trial failed on two consecutive runs at its step 4 with `no CRS detection rule id found in request details`: its `find_fp_row` accepted the newest blocked `/search` row, which could be an HTTP 421 routing-retry row carrying no managed-signature ids (or a reflected-XSS probe) while the real false-positive row was still being written to the access log. This change makes the row lookup wait for the documented HTTP 403 row with a non-XSS managed-signature rule id (`false_positive_row`, shared with `verify`), with regression cases in `tests/ai_operator_trial_test.py`. That is a test-harness fix, not a product change; product code is unchanged from `93deb99e`.

## Latency and throughput

Measured on 2026-12-30 with `AEGIS_BENCHMARK_REPORT=<file> python3 tests/container-smoke.py aegis-waf:efficacy` (image built from `93deb99e`, image id `sha256:09ca9f650ee696901de18890e72461ccf6e87c21eee3c83d3fb7496e73a0bdf7`). The run held the fleet's exclusive `alone` lock, so no fleet gate or heavy test ran beside it; the machine is one 32-CPU x86-64 Linux host with the client, gateway, upstream and PostgreSQL sharing the host, and other agents' light work may have shared the host. Each phase used 64,000 successful small HTTP/1.1 keep-alive GETs with 16 client threads. PostgreSQL access logging was active; evidence capture and bot/flood controls were off.

| Path | p50 | p99 | Mean | Requests/s |
| --- | ---: | ---: | ---: | ---: |
| Direct upstream | 0.687 ms | 2.783 ms | 0.826 ms | 19,206.9 |
| Aegis, no rules | 1.681 ms | 3.285 ms | 1.755 ms | 9,086.7 |
| Aegis, 10 rules | 1.689 ms | 3.274 ms | 1.762 ms | 9,054.9 |
| Aegis, 100 rules | 1.691 ms | 3.282 ms | 1.766 ms | 9,042.1 |
| Aegis, bundled CRS baseline | 1.683 ms | 3.359 ms | 1.762 ms | 9,042.7 |
| Aegis, CRS + contract validation | 1.699 ms | 3.288 ms | 1.773 ms | 8,979.6 |
| Aegis, CRS + contract enforcement | 1.695 ms | 3.275 ms | 1.766 ms | 9,023.1 |

Every measured response succeeded; dropped access logs, dropped evidence samples, dropped stdout logs and background worker panics were zero. Compared with the earlier 2026-10-25 snapshot on the same host model, this run has a faster direct upstream (19,207 vs 15,450 requests/s) but a slower gateway: CRS mean 1.76 ms vs 1.47 ms and CRS throughput 9,043 vs 10,808 requests/s, so CRS mean overhead above direct rose from about 0.45 ms to 0.94 ms. Between those snapshots the gateway gained all-request stdout export, the Coraza v3.9.0 inspection update and client-risk scoring; regardless of cause, the current overhead is larger and the [earlier dated report](benchmarks/platform-hardening-20261025.json) stays linked as history. Raw report: [forwarding-crs.json](benchmarks/2026-12-30/forwarding-crs.json).

## Security and code health

Open findings on 2026-12-30 by severity, from open GitHub issues carrying the `security-finding` label: **0 critical, 0 high, 0 medium, 2 low** (#1239, #1235). Details of findings that are not fixed stay in their private advisories and are not repeated here. Open quality issues carrying `metric:quality` are **2**: #202 (published engineering standard, enforced lint and vulnerability checks, debt burn-down) and #474 (dashboard UI review). Reproduce with `gh issue list --state open --label security-finding --json number,labels` and `gh issue list --state open --label metric:quality --json number,title`.

## Named gaps

These are missing in Aegis today, named plainly so the capability table is not read as parity: no cloud edge network or network-layer DDoS capacity (blocks at Cloudflare's edge are an optional integration, not a content delivery network); no automatic vendor push of signatures or engine updates (feed sync is operator-triggered); no JavaScript challenge or proprietary machine-learning bot score; no Lua, JavaScript or native NGINX configuration scripting; no CrowdSec, DNSBL or external IP-reputation feed (the signed community feed shares rules, not addresses); no ASN matching (geography is country-only); no Terraform provider, declarative configuration-as-code export or configuration management database; no bundled PostgreSQL cluster/failover or automatic peer configuration for high availability; no native Logpush or SIEM vendor connectors (exports are stdout JSON events, optional disk spool and Prometheus metrics); OpenAPI validation covers a documented subset and enforcement is opt-in; body and response inspection are bounded and optional, and binary WebSocket messages and binary gRPC are not body-inspected. See [Limitations](limitations.md).
