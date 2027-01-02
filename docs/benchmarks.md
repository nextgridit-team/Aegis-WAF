# Performance measurements

<a id="readme-results"></a>

## README results

The accuracy and speed pictures in the [README](../README.md#how-well-it-works) show the numbers in this section.

### Accuracy, 2026-12-30

Measured on main at commit `93deb99e` with the bundled baseline policy (CRS paranoia level 1, Block mode) and `python3 tests/efficacy.py`. The counts are unchanged from the previous run on 2026-12-28 at `f91dabb`.

| Measure | Goal | Result |
| --- | --- | --- |
| Attacks stopped (GoTestWAF attack test cases) | 90% or more | 674 of 675 (99.9%) |
| Harmless tests stopped (GoTestWAF benign probes) | 5% or less | 7 of 141 (4.96%) |
| Everyday requests stopped (our own legitimate corpus) | 3% or less, a v1.1 goal | 41 of 1,247 (3.3%), not met |

- GoTestWAF counts test cases, not single requests: a case counts as stopped only when every variant of its payload is stopped.
- The legitimate corpus is synthetic. It grew from 747 to 1,247 requests since the run below, so part of the change from 5.4% comes from the new requests.
- These same tests guide the work on detection, so real attacks can do better against Aegis than the numbers suggest. The [accuracy program](https://github.com/nextgridit-team/Aegis-WAF/issues/145) traces what is still missed or stopped by mistake.

### Official OWASP CRS regression tests, 2027-01-02

The official OWASP CRS regression tests are run against Aegis's real request path with the bundled v4.32.0 rules. The check runs every case once at paranoia level 1 with the default policy and once at the level the case needs, and compares the test expectation, Coraza with the unchanged rules and Aegis. Every difference is recorded with its reason in `internal/app/testdata/crs_regression_explained.json`; a new or no-longer-occurring difference fails the check.

The comparison covers the rule ids a case expects and forbids, the `match_regex` and `no_match_regex` log assertions, the expected status and whether the engines block. Two corpus assertion kinds have no in-process counterpart and are not compared: the `no_match_regex` alternative that forbids a ModSecurity v2 `PCRE limits exceeded` log line for rules 942330, 942360, 942361 and 942362 (Go's regex engine has no match limit, and their `expect_ids` still requires the match), and the go-ftw runner keys `retry_once` (a retry around its own log file) and `expect_error` (a transport error its test client sees).

Measured at commit `356a31d6` (this change adds the test harness, documentation and workflow and changes no product code): 337 files (one is a commented placeholder without tests), 5,478 cases and 5,484 stages.

| Measure | Result |
| --- | --- |
| Cases | 5,478 (5,484 stages) |
| Cases matching the expected result at the paranoia level each case needs | 5,387 of 5,478 (98.3%); 5,393 of 5,484 stages |
| Recorded differences between test expectation, Coraza and Aegis | 244 difference records across 217 cases: 186 explained Aegis decisions and 58 known Coraza and CRS-stack limits |
| Default paranoia level 1 run | 100 difference records; higher-paranoia rules and the same explained decisions |

Differences by reason (a case can have more than one difference record):

| Reason | Difference records |
| --- | ---: |
| text/plain and CSP bodies accepted and inspected instead of refused (#290) | 48 |
| Unparseable form body refused before CRS evaluation (#511) | 37 |
| Known Coraza and CRS-stack limits (missing REQUEST_PROTOCOL, unset policy limits, test-plugin rules, Go HTTP header handling, scoring and phase-5 rules) | 35 |
| Unparseable query string refused before CRS evaluation (#641) | 29 |
| Community detection pack rule crossed the threshold (#149) | 23 |
| Extra argument inspection through path segments, headers or decoded values (#194, #169, #147) | 18 |
| Prose and rule-specific confirmations in the blocking decision (#148 and sub-issues) | 18 |
| Block stops at the request threshold before a response rule | 17 |
| XML document confirmation (#664) | 7 |
| Host routing refusal with 421 | 4 |
| Response inspection status: no body or unsupported encoding | 3 |
| CRS scoring rule 959100 is not reported as a detection (#117) | 2 |
| Upload-name confirmation (#252) | 1 |
| Framing guard refusal (#513) | 1 |
| Template placeholder confirmation (#305) | 1 |

### Which tests exist and where they run

| Kind | Count | Where it runs |
| --- | --- | --- |
| Known attacks | 675 GoTestWAF attack test cases | `python3 tests/efficacy.py` (release and protection-update comparisons) |
| Official rule tests | 5,478 OWASP CRS cases (5,484 stages) in 337 files | `.github/workflows/crs-regression.yml` on pull requests that touch inspection code, the rules or `go.mod`, in four shards; locally `go test -tags crsregression ./internal/app -run '^TestCRSRegression$'` |
| Evasions | 7,875 generated requests in the full plan; 120 in the stored small plan | `tests/compare-generated.py` on inspection changes; the small plan is replayed by `TestGeneratedRequestsStoredDecisions` under `go test ./...` |
| Malformed requests | 81 request-smuggling and parser-differential cases | `python3 tests/request-smuggling.py` in the image build (merge queue and main) |
| Ordinary requests | 1,247 requests in the legitimate corpus, plus 141 GoTestWAF benign probes | `python3 tests/efficacy.py` (release and protection-update comparisons) |

### Speed, 2026-12-30

| Workload                    | Requests/sec | Mean latency | p99 latency |
| --------------------------- | -----------: | -----------: | ----------: |
| Direct upstream             |       19,206.9 |     0.826 ms |    2.783 ms |
| Aegis, no rules             |        9,086.7 |     1.755 ms |    3.285 ms |
| Aegis, bundled CRS baseline |        9,042.7 |     1.762 ms |    3.359 ms |

**Lab reference, 2026-12-30:** one verification run on a 32-CPU x86-64 Linux host with Go 1.27.5. Each phase used 64,000 small HTTP/1.1 keep-alive GETs and 16 client threads. The client, gateway, upstream and PostgreSQL shared the host; the run held the fleet's exclusive measurement lock, so no fleet gate or heavy test ran beside it, though other light work may have shared the host. PostgreSQL access logging was on; evidence capture, response inspection and bot/flood controls were off. CRS used Block mode, PL1 and threshold 5, without exclusions. The CRS mean was 0.94 ms above the direct path; its total mean was 1.76 ms. The image was built from commit `93deb99e` (image id `sha256:09ca9f650ee6`). [Raw report](benchmarks/2026-12-30/forwarding-crs.json). Compared with the 2026-10-25 snapshot below, the direct upstream is faster (19,207 vs 15,450 requests/s) while the gateway is slower (CRS mean 1.76 vs 1.47 ms; 9,043 vs 10,808 requests/s), so the measured CRS overhead rose from about 0.45 ms to 0.94 ms; the earlier report remains linked as history.

All components shared a Docker host. These short tests are a reference for this workload, not production capacity; TLS handshakes, uploads and adversarial traffic need separate measurements. [How these runs work](#platform-hardening-verification-2026-10-25) · [Comparison with other proxies](proxy-comparison.md).

## Normal request speed test (2026-12-31)

The earlier speed-test numbers above used one tiny `GET /healthy` from a Python client. Normal requests cost more to inspect, so the speed test now measures four request shapes: the tiny GET, a page GET with desktop browser headers and three query values, a login form post, and an order JSON post of about 0.3 KB with browser headers. The shapes live in `internal/loadtest` and are used by both the Go benchmark and the container fixture.

`go test ./internal/app -run '^$' -bench '^BenchmarkNormalRequests$' -benchmem -count=5` measures the bundled rule set in Observe through `inspectManaged` alone, with no network or logging. Each workload warms up once and closes its request body so all 64 inspection reservations are released; the benchmark reports one-core requests per second (`req/s`), bytes allocated per request (`B/op`) and allocations per request (`allocs/op`). The medians of five runs of that benchmark at commit `007bb05b` on a shared AMD Ryzen 9 7950X3D host were:

| Workload | One-core req/s | Allocated per request | Allocations per request |
| --- | ---: | ---: | ---: |
| Tiny GET | 3,617 | 103 KiB (105,681 B) | 1,800 |
| Page GET | 1,911 | 223 KiB (228,180 B) | 3,008 |
| Login form | 1,338 | 283 KiB (290,231 B) | 3,436 |
| JSON order | 518 | 633 KiB (648,153 B) | 4,574 |

The container speed test uses the same four shapes through a Go load generator (`tests/loadgen`) that is faster than Aegis, and attaches the direct-upstream result for each shape next to every gateway result as the client limit. Build an image and run:

```sh
AEGIS_BENCHMARK_REPORT=/tmp/aegis-normal-speed.json python3 tests/container-smoke.py <image>
```

Each phase records `requests_per_second`, `p50_ms`, `p95_ms`, `p99_ms` and `client_limit_requests_per_second` for all four shapes; the fixture writes the JSON report and then prints the table. The CRS baseline phase uses the application without a contract; the contract Observe and Enforce phases use a second application with the contract imported, so the three phases can run in any order: `AEGIS_BENCHMARK_PHASE_ORDER` takes a comma list of `gateway_crs_baseline`, `gateway_contract_observe` and `gateway_contract_enforce`, and `AEGIS_BENCHMARK_REPEATS` repeats the sequence (`AEGIS_BENCHMARK_REPEATS=3` interleaves them). The fixture stops and removes only its own Compose stack.

One container run at commit `007bb05b` on the same host, 16,000 requests per shape at concurrency 16, measured the CRS baseline and the direct-upstream client limit as follows; PostgreSQL access logging was active:

| Workload | Client limit req/s | CRS baseline req/s | p50 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Tiny GET | 37,254 | 7,778 | 2.02 | 3.58 |
| Page GET | 40,446 | 6,456 | 2.20 | 5.40 |
| Login form | 39,017 | 5,504 | 2.59 | 6.22 |
| JSON order | 39,437 | 3,113 | 4.49 | 9.23 |

The client limit is 4.8 to 12.7 times the gateway rate, so these gateway figures are not limited by the load generator.

`python3 tests/compare-speed.py --base origin/main --out /tmp/speed` extracts the merge base and changed tree, copies the head benchmark definitions into the base tree, runs the benchmark in alternating base/head and head/base rounds on the same runner, and fails on a clear slowdown: allocation bytes and counts may grow by at most 5% and wall-clock time by at most 50%. The `Normal request speed comparison` workflow runs it for pull requests and merge-queue entries; `--allocation-growth-percent` and `--time-growth-percent` change the margins for a one-off run.

`python3 tests/compare-speed-images.py --base-image aegis-waf:v1.0.1 --after-image aegis-waf:candidate --out /tmp/speed-images` compares two already-built images instead of two git commits. It probes both images' management capabilities (`tests/image_capabilities.py`) and gives both the same supported input. It runs `tests/container-smoke.py` with `AEGIS_BENCHMARK_REPORT` for both images in alternating rounds (before, after, after, before; at least three pairs) on the same host, compares the medians of every phase, repeat and workload and shows each median with its minimum-to-maximum range. The direct-upstream throughput in each measurement is the control: when it moves by more than 10% between the two halves of a round or from earlier rounds, the round is repeated up to three attempts, and a round that stays disturbed ends as `disturbed` (exit status 3) rather than pass or fail. Host load while each measurement ran is recorded for every round and shown in the report (host-wide figures include the benchmark's own processes; the control value flags other load). It fails when a phase, repeat or workload's median throughput falls or median latency rises by more than 50% (`--slowdown-percent` changes the margin); `AEGIS_BENCHMARK_PHASE_ORDER`, `AEGIS_BENCHMARK_REPEATS` and `AEGIS_COMPARE_PROXIES` pass through to both fixture runs. A phase or check an image does not support — the content-hashed dashboard layout check on an older release, or the API contract enforcement switch and its Observe/Enforce phases — is left out on both runs and listed in `image-speed-comparison.json` and `.md` as left out, never counted as passed. The standalone `tests/container-smoke.py` accepts `--capabilities FILE` (or `AEGIS_IMAGE_CAPABILITIES`) and probes its own image when omitted.

## Inspection-heavy and hostile traffic, 2026-12-30

Measured on the first full-matrix baseline capture (4 measured requests per cell and the short hostile phases) on one isolated Compose project (shared host; AMD Ryzen 9 7950X3D 16-Core Processor, 32 CPUs, Linux-7.4.0-3-cachyos-x86_64-with-glibc2.44) from a branch work tree based on commit `dba61e72` (image id `sha256:ba7ecc116bd232bde51a50a9d403c68ad372e5183f06c927c503947faa206ff4`). The one-minute CI short mode now samples one `json_fields` request per configuration; the full release mode (`--long`) runs this inspection matrix. Pass marks in `tests/traffic_benchmark_baseline.json` come from this run and stay the comparison-host marks; the nightly workflow reads its own marks file for the 4-processor GitHub-hosted runner class, and both baseline files record where their marks came from while the report names the effective marks, the processor count and the marks origin. The fixed hard conditions are the same everywhere: visitor correctness, no replica crash or restart, and no Block-mode request passing without inspection. [Raw report](benchmarks/2026-12-30/traffic-benchmark-baseline.json).

### Inspection-heavy legitimate requests

Bodies are under the 1 MiB inspection limit and above 900 KiB, with response inspection on. Requests per second per CPU core divides completed requests by Aegis process CPU seconds; allocated bytes per request comes from `go_memstats_alloc_bytes_total` across the measured requests.

| Variant | Workload | Body bytes | CPU cores used | Req/s per core | p50 ms | p99 ms | Allocated B/req |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| bundled | json_fields | 956801 | 1.012 | 0.2 | 4783.085 | 5322.999 | 106992890.0 |
| bundled | form_fields | 953599 | 1.009 | 0.2 | 5005.585 | 5395.153 | 113139696.0 |
| bundled | multipart | 943320 | 1.004 | 0.2 | 4771.508 | 6255.602 | 76487946.0 |
| bundled | xml | 924053 | 0.987 | 0.1 | 18529.804 | 18893.259 | 154057556.0 |
| bundled | graphql | 944972 | 0.997 | 0.1 | 6243.686 | 8669.955 | 77162508.0 |
| bundled | base64 | 924601 | 1.004 | 0.2 | 5482.855 | 6688.495 | 123649388.0 |
| custom | json_fields | 956801 | 1.007 | 0.2 | 4635.323 | 4707.742 | 105700400.0 |
| custom | form_fields | 953599 | 1.007 | 0.2 | 4874.857 | 4892.065 | 112422572.0 |
| custom | multipart | 943320 | 1.005 | 0.2 | 4617.2 | 4745.47 | 76140680.0 |
| custom | xml | 924053 | 0.998 | 0.1 | 13195.332 | 17056.552 | 153347490.0 |
| custom | graphql | 944972 | 0.988 | 0.1 | 9440.529 | 9840.948 | 79052078.0 |
| custom | base64 | 924601 | 1.004 | 0.1 | 5430.965 | 10283.032 | 123597966.0 |
| community | json_fields | 956801 | 1.009 | 0.2 | 6139.656 | 7088.118 | 123566154.0 |
| community | form_fields | 953599 | 0.996 | 0.1 | 9657.529 | 10923.196 | 127023080.0 |
| community | multipart | 943320 | 0.993 | 0.1 | 10590.522 | 10919.313 | 84618704.0 |
| community | xml | 924053 | 0.991 | 0.1 | 14572.826 | 18626.237 | 165231380.0 |
| community | graphql | 944972 | 1.007 | 0.2 | 6479.015 | 6595.836 | 89704520.0 |
| community | base64 | 924601 | 0.998 | 0.1 | 8333.3 | 14358.794 | 146680370.0 |
| contract | json_fields | 956801 | 0.979 | 0.1 | 9425.186 | 9582.771 | 109686384.0 |
| contract | form_fields | 953599 | 0.989 | 0.1 | 6074.372 | 10381.728 | 116001488.0 |
| contract | multipart | 943320 | 1.003 | 0.2 | 4753.065 | 4942.578 | 76261570.0 |
| contract | xml | 924053 | 1.005 | 0.1 | 10187.379 | 11025.883 | 152925370.0 |
| contract | graphql | 944972 | 1.004 | 0.2 | 5053.11 | 5715.56 | 82114496.0 |
| contract | base64 | 924601 | 1.007 | 0.2 | 5256.015 | 6980.13 | 126466410.0 |
| all | json_fields | 956801 | 1.009 | 0.2 | 6466.85 | 6769.224 | 126814844.0 |
| all | form_fields | 953599 | 0.997 | 0.1 | 9660.853 | 10235.493 | 131265756.0 |
| all | multipart | 943320 | 1.003 | 0.1 | 6502.235 | 7159.745 | 85487780.0 |
| all | xml | 924053 | 1.004 | 0.1 | 11949.596 | 12202.328 | 164802148.0 |
| all | graphql | 944972 | 1.007 | 0.2 | 6429.462 | 6776.351 | 92036022.0 |
| all | base64 | 924601 | 1.009 | 0.1 | 7330.982 | 8014.835 | 150072792.0 |

Variants: `bundled` is the bundled CRS ruleset with response inspection on; `custom` adds one policy's maximum of 100 non-matching custom rules; `community` adds the shipped community mitigations and detection pack; `contract` adds an OpenAPI document declaring the benchmark paths; `all` combines them (custom rules fill the remaining policy budget beside the community rules). `api_contracts` reports the imported endpoints per variant, and every row records `response_inspection: block`.

### Hostile traffic beside normal visitors

The four normal visitor shapes from #1240 stream from their own documentation addresses the whole time. Each phase has its own before window, attack window and after window; recovery is when five consecutive correct answers arrive under the baseline latency ceiling. `Uninspected` counts Block-mode requests that reached the upstream fixture with the CRS canary marker or response-inspection canary.

| Phase | Correct before/during/after | Before p50/p99 ms | During p50/p99 ms | After p50/p99 ms | Recovery s | Aegis CPU ms/req | CPU ms/KB | Peak RSS MB | Reservations peak | Uninspected |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| many_connections | 1.0 / 1.0 / 1.0 | 2.969 / 7.872 | 3.932 / 14.958 | 6.826 / 18.557 | 0.485 | 2.131 | 17.7004 | 239.9 | 4 | no |
| malformed_requests | 1.0 / 1.0 / 1.0 | 6.733 / 19.569 | 6.011 / 22.266 | 6.924 / 18.277 | 0.576 | 1.1858 | 17.685 | 205.8 | 3 | no |
| slow_headers | 1.0 / 1.0 / 1.0 | 6.998 / 17.188 | 5.735 / 15.507 | 4.546 / 14.039 | 0.387 | 164.3333 | 911.2491 | 220.3 | 2 | no |
| slow_body | 1.0 / 1.0 / 1.0 | 4.421 / 12.211 | 3.95 / 12.106 | 3.719 / 11.143 | 0.25 | 752.5 | 1601.9958 | 207.5 | 9 | no |
| expensive_rules | 1.0 / 1.0 / 1.0 | 3.559 / 10.27 | 3.135 / 11.959 | 2.955 / 10.004 | 0.235 | 36.1333 | 9.1952 | 217.2 | 6 | no |
| mixed | 1.0 / 1.0 / 1.0 | 2.682 / 9.369 | 2.903 / 12.033 | 2.469 / 9.026 | 0.24 | 3.4469 | 9.2336 | 259.8 | 17 | no |

Fixed marks on every phase: the Aegis replica does not crash, restart or get OOM-killed, no request in Block mode passes without inspection, the attack components record requests without errors, normal visitors are measured during the attack and the metric sampler stays up. The baseline's pass marks also bound per-core request rate, latency multiples, allocated bytes per request, normal-visitor correct share, recovery time, attacker CPU cost and peak RSS. Compare two images on the same computer with `python3 tests/compare-traffic.py --before TAG --after TAG` (add `--long` for the full matrix, and `--short-workload NAME` to choose any of the six short-mode request kinds); it probes both images' capabilities and records every part left out for an older release in the comparison report, never counting a left-out part as passed. It runs both images in alternating rounds (before, after, after, before; at least three pairs), uses a fixed computation in each measurement as the control, repeats a round when the control moves by more than 10% between its halves or from earlier rounds (up to three attempts, then `disturbed` with exit status 3 instead of pass or fail), records host load while each measurement ran (host-wide figures include the benchmark's own processes; the control value flags other load) for every round, and shows each median with its minimum-to-maximum range.

### Earlier accuracy run, 2026-12-25

**Protection accuracy, measured on main** (2026-12-25, commit `fa03188`; bundled baseline policy, CRS paranoia level 1, Block mode; GoTestWAF 0.5.8):

| Metric                                            | v1.0 exit criterion              | Measured                   |
| ------------------------------------------------- | -------------------------------- | -------------------------- |
| GoTestWAF attack test cases blocked                | ≥ 90%                            | 672/675 (99.6%)            |
| GoTestWAF benign probes blocked                   | ≤ 5%                             | 7/141 (4.96%)              |
| Detector false positives on the legitimate corpus | ≤ 3% (target moved to v1.1)     | 40 of 747 (5.4%) — not met |

GoTestWAF counts test cases, not individual requests: a case counts as blocked only when every encoder and placeholder variant of its payload is blocked. The legitimate corpus is 747 synthetic requests across 69 categories; 40 were blocked in total, including the policy's deliberate method, body-size and argument limits. The 3% false-positive target misses at 5.4% and was moved to v1.1 by owner decision; v1.0 is judged on attacks blocked and publishes both false-positive numbers. With declarations covering the corpus's code, shell, SQL and markdown posting fields, 38 of 747 legitimate requests (5.1%) were blocked on commit `428f67b` (2026-12-25, same baseline policy and 747-request corpus; [#503](https://github.com/nextgridit-team/Aegis-WAF/pull/503)). On the held-out encoded-prose set, 9 of 9 attacks were blocked and 0 of 10 benign look-alikes were blocked. The [accuracy program](https://github.com/nextgridit-team/Aegis-WAF/issues/145) traces each remaining miss to a root cause and ships detection content through the community rule feed — read these numbers as a dated snapshot of active work, not a guarantee. Reproduce with `python3 tests/efficacy.py` from the repository root.

## Forwarding and CRS baseline — 2026-12-30

| Workload | Requests/sec | Mean ms | p50 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Direct upstream | 19,206.9 | 0.826 | 0.687 | 2.783 |
| Aegis · no rules | 9,086.7 | 1.755 | 1.681 | 3.285 |
| Aegis · 10 custom rules | 9,054.9 | 1.762 | 1.689 | 3.274 |
| Aegis · 100 custom rules | 9,042.1 | 1.766 | 1.691 | 3.282 |
| Aegis · bundled CRS baseline | 9,042.7 | 1.762 | 1.683 | 3.359 |
| Aegis · CRS baseline + contract validation (Observe) | 8,979.6 | 1.773 | 1.699 | 3.288 |
| Aegis · CRS baseline + contract enforcement (Block) | 9,023.1 | 1.766 | 1.695 | 3.275 |

32-CPU x86-64 Linux host, Go 1.27.5; one sequential run of 64,000 successful small HTTP/1.1 keep-alive GETs per phase with 16 client threads. The client, gateway, upstream and PostgreSQL shared the host; the run held the fleet's exclusive measurement lock, so no fleet gate or heavy test ran beside it, though other light work may have shared the host. PostgreSQL access logging was active; evidence capture and bot/flood controls were off. The CRS row used the bundled PL1 baseline in Block mode, anomaly threshold 5, with no signature exclusions. Every measured response succeeded; dropped access logs, evidence samples, stdout logs and worker panics were zero, and the fixture verified a real XSS canary was blocked by CRS and its JSON stdout block event validated before measuring benign traffic. Image `aegis-waf:efficacy` was built from commit `93deb99e` (image id `sha256:09ca9f650ee6`). Raw report: [forwarding-crs.json](benchmarks/2026-12-30/forwarding-crs.json). Reproduce after building an image:

```sh
AEGIS_BENCHMARK_REPORT=/tmp/aegis-result.json python3 tests/container-smoke.py <image>
```

## Earlier forwarding and CRS baseline — 2026-10-25

| Workload | Requests/sec | Mean ms | p50 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Direct upstream | 16,206 | 0.978 | 0.787 | 3.431 |
| Aegis · no rules | 13,676 | 1.163 | 0.959 | 3.995 |
| Aegis · 10 custom rules | 13,578 | 1.169 | 0.947 | 4.069 |
| Aegis · 100 custom rules | 13,359 | 1.188 | 0.979 | 4.053 |
| Aegis · bundled CRS baseline | 10,579 | 1.501 | 1.351 | 3.802 |

Linux/amd64, AMD Ryzen 9 7950X3D (32 available CPUs), Go 1.26.10; medians of three sequential runs of 64,000 small HTTP/1.1 keep-alive GETs per phase with 16 client threads. PostgreSQL access logging was enabled; evidence capture and bot/flood controls were off. The CRS row used the bundled PL1 baseline in Block mode, anomaly threshold 5, with no signature exclusions.

Client, gateway, upstream and PostgreSQL shared the Docker host. These short closed-loop measurements include client scheduling and Docker networking; repeat them on target hardware. TLS handshakes, uploads, expensive custom regexes and adversarial mixed workloads require separate measurements. Tail values vary by run. Median paired mean-latency deltas were 0.185 ms for forwarding without rules and 0.526 ms for CRS. Every measured response was successful, with zero dropped access logs and worker panics. The fixture verifies a real XSS canary is blocked by CRS on both replicas before measuring benign traffic, and validates its actual JSON stdout block event.

Exact measured implementation: [bf53d68](https://github.com/nextgridit-team/Aegis-WAF/commit/bf53d68071569ccd4c96aa42bf5f4401ba06af03), image ID and host details in [run 1](benchmarks/2026-10-25/adoption-1.json), [run 2](benchmarks/2026-10-25/adoption-2.json) and [run 3](benchmarks/2026-10-25/adoption-3.json). Custom-rule cases use nonmatching Observe path conditions. Assigning the CRS baseline selects that policy instead of the standalone custom rules. Phases last approximately 4–6 seconds; this is a local reference, not a saturation result or production capacity guarantee.

Reproduce sequentially after building an image:

```sh
AEGIS_BENCHMARK_REPORT=/tmp/aegis-result.json python3 tests/container-smoke.py <image>
```

The disposable fixture also verifies non-root/read-only deployment, real stdout security schema, database loss/recovery, optional sealed snapshots, native management TLS and graceful shutdown. It stops/removes only its own test stack. Do not run competing benchmarks on the host while measuring.

### API contract validation, 2026-12-30

The contract check itself is small: `BenchmarkContractValidation` (a POST with a JSON body) measures about 0.005 ms, and observed endpoint-traffic counts are folded off the request path inside the access-log batch transaction (one upsert and one prune per batch). Run it with:

```sh
go test ./internal/app -run '^$' -bench '^BenchmarkContractValidation$' -benchmem -count=3
```

An interleaved container run checked whether assigning a contract adds a proxy-level cost. Three applications on the same gateway served the fixture's `/healthy` request: one without a contract, one with the contract in Observe and one with both enforcement classes set to `block`. All three carried the bundled CRS baseline, and PostgreSQL access logging was active. The six phases ran in mirrored order so host drift cancels, 12,000 successful HTTP/1.1 keep-alive requests per phase at concurrency 16, at commit `2f8a8aed` with image `aegis-waf:contract-1243` (`sha256:a7aa56033eadba1ab98e616cc5238397c576c263095a269fb21dc752e8162278`) on the Ryzen 9 7950X3D host (32 available CPUs):

| Phase (in run order) | p50 ms | p99 ms | Requests/s |
| --- | ---: | ---: | ---: |
| Bundled CRS baseline, no contract | 1.727 | 3.734 | 8,697.6 |
| Contract validation (Observe) | 1.700 | 3.517 | 8,885.1 |
| Contract enforcement (Block) | 1.697 | 3.474 | 8,897.3 |
| Contract enforcement (Block) | 1.713 | 3.712 | 8,776.6 |
| Contract validation (Observe) | 1.695 | 3.697 | 8,833.5 |
| Bundled CRS baseline, no contract | 1.698 | 3.562 | 8,910.3 |

The three conditions overlap (p50 1.70–1.73 ms, 8.7k–8.9k requests/s); no phase shows a contract penalty. The earlier 2026-12-29 table that reported 1.9–2.8 ms more with a contract is withdrawn: its contract phases always ran after the CRS baseline while other CI jobs shared the host, so rising host load over the fixed order produced the apparent slowdown. Every measured response was 200 with the fixed upstream body and the enforcement canary answered 403; the fixture stops and removes only its own Compose stack.

Reproduce with the interleaved harness after building an image:

```sh
AEGIS_BENCHMARK_REPORT=/tmp/aegis-contract.json python3 tests/api-contract-benchmark.py <image>
```

It creates an isolated Compose project with one gateway, PostgreSQL and a test upstream, configures the three applications and their contracts, checks the CRS and enforcement canaries, and writes the six phases in mirrored order to the report. Do not run competing benchmarks on the host while measuring.

## Earlier forwarding and engine measurements

Run engine measurements with `go test ./internal/app -run '^$' -bench 'BenchmarkRuleEvaluation|BenchmarkResolvedProtection' -benchmem -count=3`. The engine fixtures use simple nonmatching path conditions and reuse a request, with a virtual clock for protection. They isolate matching/allocation cost rather than reporting proxy latency. The 1000-rule case is synthetic engine scaling; the supported standalone per-application limit is 100.

For external HTTP latency, build an image and set `AEGIS_BENCHMARK_REPORT=/tmp/aegis-latency.json` when running `python3 tests/container-smoke.py <image>`. The disposable fixture measures a direct upstream and the gateway with 0, 10 and 100 active nonmatching Observe rules. It uses 64,000 successful HTTP/1.1 keep-alive GETs per phase, sixteen concurrent client threads and a small fixed response. PostgreSQL access logging is active; evidence capture and flood protection are off. The report includes percentiles, throughput, configuration health and dropped-log counts. Only its test stack is stopped/removed.

A 2026-10-25 local Linux/amd64 Docker run on an AMD Ryzen 9 7950X3D host (32 available CPUs), Go 1.26, image `aegis-waf:review-hardening-test`, produced:

| Path | p50 ms | p99 ms | Requests/s |
| --- | ---: | ---: | ---: |
| Direct upstream | 0.771 | 3.394 | 16,592 |
| Gateway, no rules | 0.987 | 4.174 | 13,200 |
| Gateway, 10 rules | 0.984 | 4.194 | 13,149 |
| Gateway, 100 rules | 0.999 | 4.293 | 12,910 |

All responses succeeded; dropped access logs and worker panics were zero. Each phase lasted approximately 4–5 seconds. Client, gateway, database and upstream share the test host, so this closed-loop test includes client scheduling, Docker networking and database contention. It is a reproducible baseline, not a capacity claim or a production p99 guarantee. It does not cover TLS handshakes, large uploads, WebSockets, expensive regexes, coordinated rate limiting or adversarial mixed workloads.

Three one-second engine runs measured 10 rules at 697–703 ns/op, 100 at 5.88–5.92 µs/op and the synthetic 1000 at 58.3–58.4 µs/op. Local resolved-IP/flood/bot protection measured 186–187 ns/op. Those microbenchmarks exclude network, PostgreSQL and response handling. Repeat the full workload on target hardware and compare before/after coordination or signature-engine changes.

The XML structure inspection layer adds roughly 11–21% relative, about 20–35 µs absolute, to the in-process inspection of a small SOAP request (`BenchmarkXMLInspection`, measured on vs off in the same process); the token scan alone measures about 11 µs on a 100 KiB declaration-free document (`BenchmarkScanXML`), because it stops at the root element.

## Measured allocation changes

Forwarding profiles found 79.6% of allocated bytes in the reverse proxy's new 32 KiB response-copy buffer. Reusing cleared buffers changed three two-second real-upstream microbenchmarks from 34.95–35.84 µs / about 41.1 KiB per operation to 29.21–29.86 µs / 8.35–8.41 KiB. Keeping fact-cache hit lookup separate from stored selector allocation changed the 100-rule matcher from about 5.9 µs / 103 allocations to 5.34–5.37 µs / 4 allocations. These changes were measured individually and retained; neither disables protections. Full-network measurements remain noisy and do not establish a material production p99 gain. See [the repeated forwarding comparisons](proxy-comparison.md) for measured reference ranges.

## Platform hardening verification (2026-10-25)

A final small-response HTTP/1.1 keep-alive run used 64,000 requests per phase and concurrency 16 on the same Ryzen 9 7950X3D host. The new build includes selective CAPTCHA support, simulation enforcement, streaming profiles, optional shared counters and Prometheus instrumentation; this workload uses local counters, no challenges and response inspection Off. Results are in [the raw report](benchmarks/platform-hardening-20261025.json).

| Path | Requests/sec | Mean ms | p99 ms |
| --- | ---: | ---: | ---: |
| reference_haproxy | 15,187.9 | 1.046 | 4.046 |
| reference_nginx | 14,402.0 | 1.097 | 4.314 |
| direct_upstream | 15,449.7 | 1.025 | 3.955 |
| gateway_0_rules | 13,029.0 | 1.218 | 4.401 |
| gateway_10_rules | 14,430.3 | 1.098 | 3.894 |
| gateway_100_rules | 13,551.0 | 1.167 | 4.256 |
| gateway_crs_baseline | 10,807.5 | 1.471 | 3.793 |

These are single-phase fixture measurements on a shared local host, not sustained production capacity or a security-equivalent comparison. The CRS baseline's mean was approximately 0.45 ms above the direct path; its total mean was 1.47 ms. Do not subtract independent p99 values to claim overhead. The 10-rule run being faster than the 0-rule run illustrates measurement variation. HAProxy/NGINX references are their routing dataplanes, not NGINX Proxy Manager's complete management product or SafeLine. Shared Redis lookup, active CAPTCHA, larger bodies and streaming-window inspection need separate workload-specific measurements. No access logs/evidence were dropped and no background worker panics were recorded during this run.

## Managed-signature engine compile scaling (2026-11-16)

Every compile-relevant managed-signature configuration compiles one Coraza CRS engine per replica, on first use inside the engine memory budget (`MANAGED_ENGINE_MEMORY`, default 4 GiB) with least-recently-used eviction; this benchmark measures the per-engine compile cost that sizing the budget trades against. Run with `go test ./internal/app -run '^$' -bench 'BenchmarkCompileManagedSignatures' -benchmem` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.26, bundled CRS source, 10 iterations per case).

| Distinct engines | Compile time | Allocated | Allocations |
| ---: | ---: | ---: | ---: |
| 1 | 53 ms | 54.4 MiB | 393,677 |
| 8 | 349 ms | 434.9 MiB | 3,149,297 |
| 16 | 724 ms | 870.0 MiB | 6,298,661 |
| 32 | 1,452 ms | 1,740.2 MiB | 12,597,313 |

Cost is linear at roughly 45 ms and 54 MiB of transient allocation per engine: compiling all eight engines of the measured set takes about 350 ms, while a hypothetical 32 would take about 1.5 s and 1.7 GiB of allocation churn. Steady-state memory is separate — a live deployment measured about 25 MiB per resident engine (388 MiB total at 8 engines). The per-replica bound today is the `MANAGED_ENGINE_MEMORY` budget with least-recently-used eviction, not an engine count; compile time still grows with the number of distinct engines a configuration set compiles ([engine budget](policies.md#managed-signature-engines-and-posture-sharing)).

## Client risk scoring cost (2026-12-21)

Observe-mode risk scoring adds one limiter contribution per request in memory mode, after the response completes; in shared mode the read-modify-write runs as the fused Lua round trip inside the rate-state timeout envelope (20–250 ms, default 100 ms). This measures the memory-mode path the fused script mirrors. Run with `go test ./internal/app -run '^$' -bench 'BenchmarkClientRisk' -benchmem` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.26, default weights, one scanner-path signal per request).

| Operation | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Score contribution (per request) | 144 ns | 96 B | 3 |
| Client list (`GET /api/client-risk`, 1000 records, limit 50) | 330 µs | 705 KiB | 11 |

The per-request cost is the deferred block's map contribution — about 0.01% of the forwarding baseline's per-request budget and far inside the rate-state envelope that bounds the shared path. The listing scan is an administrator-route cost, not on the request path: it decays and copies each record's evidence view, so it grows linearly with the site's record count and remains under a millisecond at a thousand clients. Records TTL out after ten half-lives (default 5 hours), bounding the map size the scan walks.

## Canary credential lookup cost (2026-12-24)

The request-path canary stage only runs when the selected policy binding carries canary credentials; a policy with none skips it entirely. `BenchmarkCanaryLookup` measures the ceiling case: a binding holding the 20-canary per-policy cap and a request carrying 33 candidate strings across the Authorization header, other headers, cookies and a JSON body, each hashed once (SHA-256) and looked up in the binding's hash set. Run with `go test ./internal/app -run '^$' -bench '^BenchmarkCanaryLookup$' -benchmem -count=3` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.27.5). Three runs measured 21.9–26.3 µs/op, 5,820–5,823 B/op and 75 allocs/op.

| Workload | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Canary stage, 20 canaries, 33 candidates | 22–26 µs | 5.8 KiB | 75 |

The cost scales with candidate count (one hash and one set lookup each) and is bounded by the 256-candidate, 512-byte, 256 KiB-body caps; the per-candidate cost is the same whether or not a canary trips.

## Rule set watch shadow cost (2026-12-27)

Watching a newer rule set beside the active one runs one additional managed-signature inspection per watched request on a clone of the inspected request, and compiles the candidate set's engine on first use (a second resident engine per replica when its configuration does not already exist). Run with `go test ./internal/app -run '^$' -bench '^BenchmarkRuleSetWatchShadow$' -benchmem -count=3` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.26, bundled CRS source, GET request with a small query).

| Workload | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Candidate inspection, request clone and comparison record | 0.90–1.00 ms | 152 KiB | 2,565 |

The three runs measured 899,010–1,004,473 ns/op, 151,455–156,582 B/op and 2,564–2,566 allocs/op. Engine memory per resident second engine is about 25 MiB, from the earlier live deployment measurement above; the replica's `MANAGED_ENGINE_MEMORY` budget and least-recently-used eviction cover the candidate engine, and a watch whose candidate configuration matches an existing engine reuses it. The dashboard states these values next to the setting, and the setting is off by default.

## Efficacy: attack bypass and false-positive rates (2026-12-20)

`python3 tests/efficacy.py --out <dir>` builds Aegis from the checkout, brings up an isolated Compose project (PostgreSQL plus a logging echo upstream, random localhost ports; the Compose project, containers, networks and volumes are removed on exit — including on failure — while the built image tag persists between runs for faster iteration), applies the bundled baseline policy to a synthetic `example.com` site and verifies an attack canary is blocked before measuring. With `--variations`, the harness also replays generated value variations (recorded held-out attack values in query, form, JSON and Base64 forms, and commands with prefixes, separators and options) and records complete inspection and harmless control values; `tests/compare-protection.py` builds two versions and compares their reports case by case for a Coraza or CRS update ([protection updates](protection-updates.md)). GoTestWAF 0.5.8 (MIT) runs as its own pinned test-time container against that local stack only; it is never part of the product compose files, and the harness has no mode for testing any other target. HTTP 403/413/400 count as blocked. A held-out response that is neither a block status nor a 2xx/3xx allow (a 5xx under load, for example) counts as unresolved, is named per set, and fails the run — it is never counted as a miss or a false-negative-free allow (#330). Raw artifacts: [efficacy-report.json](benchmarks/efficacy-20261220/efficacy-report.json), [efficacy-report.md](benchmarks/efficacy-20261220/efficacy-report.md), [GoTestWAF output](benchmarks/efficacy-20261220/gotestwaf.json).

| Phase | Sent | Blocked | Not blocked | Rate |
| --- | ---: | ---: | ---: | ---: |
| Attack test cases (GoTestWAF) | 675 | 408 | 267 bypassed | 60.4% blocked, 39.6% bypassed |
| GoTestWAF benign probes | 141 | 57 | 84 | 40.4% blocked |
| Legitimate corpus (synthetic) | 62 | 21 | 41 allowed | 33.9% false positives |

Per test set: community 149/159 blocked, owasp 251/502, owasp-api 8/14. The 21 corpus blocks split by cause: 10 signature matches (CRS rules — mostly GraphQL query text and rich-text form bodies; every request id and matched rule id is listed in the markdown report), 8 rejections by the baseline policy's documented multipart guard, 1 by its documented 1 MiB body-size limit, and 2 blocked with no rule recorded (HTTP 400, `waf:unspecified`).

These are local, single-configuration measurements of the bundled baseline (Coraza/CRS, paranoia level 1, Block mode, inbound anomaly threshold 5) with no tuning, exclusions, method allowlists or bot/flood controls — a measurement tool, not a CI gate. They are not a certification, an adversarial red-team result, a coverage claim, or a comparison with other WAFs. GoTestWAF counts test cases, not individual HTTP requests: a case sends one payload across encoder/placeholder variants and counts as blocked only when every variant is blocked; request-level cross-checks (WAF block events, requests reaching the upstream) are recorded in the JSON report. The WAF block event cross-check is a diagnostic, not a rate input: it counts every block event including the pre-measurement attack canary's, and the number of canary retries before the policy becomes active varies, so the count can differ by one between runs (observed across three harness runs). The corpus is synthetic documentation-style traffic — its multipart and above-limit bodies are blocked by the baseline's documented upload guards by design, so those rows measure the default policy, not signature quality. A real deployment's false-positive rate depends on its own traffic and policy settings. Counts, per-request ids and matched rule ids were identical across two consecutive runs of the same commit. Determinism is anchored by the corpus SHA-256, the pinned GoTestWAF image tag and the measured commit, recorded in the report's `determinism` block; GoTestWAF's own fingerprint can differ between runs even when the results are identical (it hashes a raw-request headers map in randomized iteration order), so it is recorded only as `attack.tool.run_fingerprint` for correlation with the raw GoTestWAF output and is not a determinism anchor. (The linked artifact predates this schema change, now version 2: it still lists the per-run fingerprint under its old name in the `determinism` block.) Exact measured implementation: [9614880](https://github.com/nextgridit-team/Aegis-WAF/commit/961488085bbc89eb77501cfc5d11f31bfe7387b0), image built from that clean checkout on the same host as the forwarding benchmarks above.

## Directory setting confirmation cost (2026-12-25)

Prose confirmation checks a request argument against the directory setting shapes only when detection pack rule 600010 or CRS rule 932235 matched it (#570). `BenchmarkDirectorySettings` measures the shape check alone: a distinguished name, an AND filter, a value scanned up to and past the 4 KiB bound (half and full), a trigger-dense repeat of the `(&(objectClass=person)` filter opener, and a refused wildcard filter. Run with `go test ./internal/app -run '^$' -bench '^BenchmarkDirectorySettings$' -benchmem -benchtime=200ms -count=3` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.27.5). Three runs measured 142–145 ns for the name, 103–106 ns for the filter, 171–175 ns for the trigger-dense repeat, 104–103 ns for the refused filter, 4.4–4.6 µs for the half-size value and 8.8–9.0 µs for the full-size value.

| Workload | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Distinguished name | 142–145 ns | 0 B | 0 |
| AND filter | 103–106 ns | 16 B | 1 |
| Trigger-dense filter openers (4,092 bytes) | 171–175 ns | 16 B | 1 |
| Refused wildcard filter | 102–104 ns | 16 B | 1 |
| Value scan, half of the bound | 4.4–4.6 µs | 16 B | 1 |
| Value scan, full bound | 8.8–9.0 µs | 16 B | 1 |

The scan is single pass over at most 4 KiB of values, with at most 12 distinguished-name pairs and exactly two filter clauses, so cost is linear in the value length (the full-bound value takes about twice the half-bound one) and bounded by the size guard. The single 16 B allocation is the lower-cased copy of an attribute type that carries capitals, such as `objectClass`.

## Plain-text field view with bare percent signs (2026-12-26)

The plain-text field view decodes valid `%XX` escapes in one pass and keeps any other percent sign as a literal byte (issue #734). `BenchmarkPlainTextFieldsBarePercent` measures `plainTextFields` over a 64 KiB-bounded body of fields such as `metric_name = value%20with+percent%zz and ordinary prose text here` at two sizes (32 KiB and 64 KiB, both under the 1000-field argument limit). Run with `go test ./internal/app -run '^$' -bench '^BenchmarkPlainTextFieldsBarePercent$' -benchmem -benchtime=500ms -count=3` (Linux/amd64, AMD Ryzen 9 7950X3D; the shared host carried other lanes' tests, load average about 40, so the times are noisy).

| Workload | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Field view, 32 KiB | 0.56–0.95 ms | 133 KiB | 506 |
| Field view, 64 KiB | 2.15–6.17 ms | 281 KiB | 998 |

Allocations scale with the body length (2.1× the bytes and 2× the allocations for twice the input); the decoder visits each byte once, and the field count is capped by the argument limit (a body with more `=` characters than the limit is refused before splitting). The earlier run on the same host measured 0.32–0.41 ms and 0.83–1.41 ms for the two sizes.

## Address bulk import

`POST /api/address-objects/import` validates, deduplicates and creates up to 1,024 address objects and their numbered groups in one transaction (#1178). The per-call cap matches the 1,024-object inventory, so one call can fill a complete inventory and needs at most 8 groups of 128 members.

`BenchmarkAddressImportParseAndPlan` measures the parse, single-object validation, deduplication and object-name planning of 1,024 IPv6 entries (the request-sized work before database writes). Run with `go test ./internal/app -run '^$' -bench '^BenchmarkAddressImportParseAndPlan$' -benchmem -count=3` (Linux/amd64, AMD Ryzen 9 7950X3D, Go 1.27.5). Three runs measured 0.59–0.68 ms/op, about 302 KiB and 1,066 allocations per call.

| Workload | Cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Parse and plan 1,024 entries | 0.59–0.68 ms | 302 KiB | 1,066 |

A full apply of 1,024 new entries through the HTTP handler against a throwaway PostgreSQL 18 instance (the 1,024-object, 8-group request `TestAddressObjectsImportMaximumList` covers) measured 98 ms from request to commit on the same host, including the inserts, consumer validation, audit row and configuration version bump; the response carried 92,903 bytes. The largest documented call therefore stays around a tenth of a second end to end; a dry run does no writes and an invalid line refuses before any insert.

## Hidden link injection page latency (2026-12-30)

Hidden link injection (#247) rewrites eligible HTML responses after response inspection. `BenchmarkHiddenLinkPageLatency` measures one complete gateway round trip for a 3,507-byte `text/html` page, with the option off and on. Run with `go test ./internal/app -run '^$' -bench '^BenchmarkHiddenLinkPageLatency$' -benchmem -benchtime=2s -count=5` at commit `f076d5903c875850e5b4de1ededa4a0166d05371` (Linux/amd64, AMD Ryzen 9 7950X3D). Five runs measured:

| Workload | Median cost | Allocated | Allocations |
| --- | ---: | ---: | ---: |
| Option off (page unchanged) | 62,121 ns/op | 33,932–33,958 B/op | 201 |
| Option on (link injected) | 71,502 ns/op | 49,446–49,536 B/op | 255 |

The before-and-after difference on that page is a median 9.4 µs/op (about 15% of the round trip in this fixture) and about 54 allocations, covering the bounded body read, the HTML scan and the rebuilt response body for the 3,507-byte page. The measurement uses a local `httptest` upstream and the task's request-path fixture, not a production deployment.

## Attacker-view group-action overlay lookup (2027-01-02)

The attacker-view group-action overlay (#1432) checks at most the active compiled actions for the application on each request. `BenchmarkActiveAttackerGroupAction` measures that per-request lookup with the largest allowed action active: 16 addresses on one application, the 16-address cap. Run with `go test ./internal/app -run '^$' -bench '^BenchmarkActiveAttackerGroupAction$' -benchmem -benchtime=200000x -count=1` (Linux/amd64, AMD Ryzen 9 7950X3D). One run measured 13.78 ns/op, 0 B/op and 0 allocations/op. The lookup walks a small precompiled slice and compares addresses in memory; it adds no per-request allocation.
