# Development and verification

Run commands from the repository root. Requirements: Go 1.26+, Node 22+ to build the dashboard and run the browser tests, and PostgreSQL 18 for integration tests. Focused certificate-form tests run with `python3 tests/browser_suites.py run onboarding renewal` after installing browser dependencies and running `make dashboard`; they intercept API calls and never contact a public CA or DNS provider. The renewal fixture covers saved/default windows, validation, error preservation, active jobs, uploaded certificates, and responsive layouts. Set `BROWSER_EXECUTABLE` to use an installed Chromium-compatible browser.

```sh
make dashboard
go test -race ./...
go vet ./...
go build -trimpath -o bin/aegis-waf ./cmd/aegis-waf

# Use a test database where the supplied user may create/drop databases; each
# test gets its own database copied from a prepared template database.
TEST_DATABASE_URL='postgres://user:password@localhost:5432/testdb?sslmode=disable' \
  go test -race -count=1 ./...
```

`python3 tests/go-integration.py` runs race-enabled tests and vet in Docker against a disposable, unexposed PostgreSQL instance and removes its resources. It also runs the complete matrix and large-input tests without the race detector (`python3 tests/matrix_tests.py run`). `python3 tests/matrix_tests.py run --part N` runs one of the three parts that the PR integration workflow runs side by side, and `python3 tests/matrix_tests.py --check` verifies that the parts cover the complete list exactly once. `python3 tests/race_tests.py run --part N` runs one of the four race-enabled PostgreSQL parts that the PR integration workflow runs side by side, each with its own PostgreSQL and Redis; `python3 tests/race_tests.py run` runs the four parts one after another, as the image build does, and `python3 tests/race_tests.py --check` verifies that every test in all packages is in exactly one part. Each part runs `go test -race -json`, prints every test's elapsed time and the part's own total against the Go timeout, and writes a warning to the job summary when the part reaches 80 percent of that timeout while it is still running. Tests use isolated databases copied from a prepared template database and exercise a real PostgreSQL database. The local ACME fixture exercises the real `golang.org/x/crypto/acme` client, registration, orders, CSR submission, shared HTTP-01 responses, two-replica issuance coordination, failed renewal preservation, backoff/manual retry, and crashed-worker recovery. It does not establish compatibility with every public CA. Other tests cover bootstrap exclusivity, cross-replica sessions/revocation, CSRF, encrypted storage/no key readback, transactional audit failures, live TLS replacement, snapshot propagation, proxy forwarding-header trust, streaming, unknown/expired SNI, and database failure behavior.

The dashboard bundle is generated at build time and is not stored in the repository; see [Dashboard assets](#dashboard-assets) for the list of generated and committed files. `make build`, `make test`, `make integration` and `make doc-screenshots` build the dashboard first. `make lint` runs the strict golangci-lint profile and `govulncheck` ratcheted to the lines you changed; the rules are written in the [engineering standard](engineering-standards.md). See [verification evidence](verification.md) for checks performed in the implementation environment and remaining deployment checks.

## Real applications false alarm measurement

`python3 tests/real_applications.py --all` measures false alarms with real self-hosted applications instead of invented requests. It starts one application after another in throwaway containers on a closed-off network, with a fixed image version and made-up data, and drives a real browser through the everyday tasks: set up, sign in, write and save a page with pictures, tables and code, upload files, search, change settings, comment, and use the application's own interface for programs. Every application runs twice with fresh data: once directly, without Aegis, so a fault of the application itself is not counted, and then behind Aegis with the default policy. Every request Aegis refuses or would refuse in watch mode is reported with the application, the action, the rule and the part of the request, grouped by cause. One stack runs at a time under 4 GB, and everything is removed at the end; this is a measurement tool and not a required check on every pull request. Use `--app NAME` for one application, `--phase direct|behind` for one phase, `--artifacts DIR` to copy the browser's recorded traffic, and `--save-recorded tests/efficacy/legit/real-applications.json` to keep the false-alarm requests, without secrets, in the legitimate test set that `tests/efficacy.py` measures. The prerequisites are Docker with Compose v2, Node 22 with `npm --prefix tests ci`, and the application images pulled once.

Measured in January 2027 (browser tasks that passed without Aegis out of the eight everyday tasks; false alarms counted against the control run). WordPress and Home Assistant were measured at commit `4c868705`, the other applications at `ec08c1d0`:

| Application | Tasks tested | False alarms | Setting needed |
| --- | --- | ---: | --- |
| WordPress | 8 (8 passed without Aegis) | 4 (2 causes) | MariaDB service, generated administrator |
| Nextcloud | 8 (5 passed without Aegis) | 17 (3 causes) | MariaDB service, generated administrator |
| Gitea | 8 (8 passed without Aegis) | 1 | SQLite built in, generated administrator |
| Vaultwarden | 8 (8 passed without Aegis) | 0 | HTTPS site certificate (self-signed, uploaded to Aegis) |
| Grafana | 8 (7 passed without Aegis) | 0 | generated administrator environment |
| Home Assistant | 8 (8 passed without Aegis) | 0 | trusted proxy range for `X-Forwarded-For` |
| Paperless-ngx | 8 (8 passed without Aegis) | 0 | Redis service, SQLite store, OCR skipped |
| Jellyfin | 8 (8 passed without Aegis) | 4 (1 cause) | none |

## Comparing detection between two builds

`python3 tests/compare-detection.py --before-image <before> --after-image <after> --out <dir>` runs the attack, legitimate and held-out sets of `tests/efficacy.py` against both images (GoTestWAF cases included) and writes `before-requests.json` and `after-requests.json`: decision, matched rules, anomaly score and inspection state of every request under a stable name (`legit/<id>`, `heldout/<set>/<id>` or `gotestwaf/<test hash>`). It compares the snapshots request by request, writes `detection-comparison.json` and `detection-comparison.md`, and exits 1 on any difference not named in the file passed with `--intended` (one stable request name per line). The run fails when the recording did not capture every request GoTestWAF itself counted as sent, so an incomplete snapshot is never compared. The script and test data come from the current checkout for both isolated stacks, so only the images differ; `--before-file` and `--after-file` compare two saved snapshots without running a stack. Before the runs it probes each image's management capabilities (`tests/image_capabilities.py`), intersects them, and passes the same capability file to both `tests/efficacy.py` runs, so a release image and a newest main build receive the same input. A held-out set whose declarations the image does not support (for example a theme-css field with `import_hosts`) is left out on both builds and listed in the request snapshots and the comparison report as left out, never counted as passed.

## Comparing two builds with generated requests

`python3 tests/compare-generated.py --before-image <before> --after-image <after> --out <dir>` compares the two images on a deterministic plan of generated requests (issue #1339). Each request is built from a rule-family payload, a carrier (query, form, JSON, XML, GraphQL, header, cookie, path or multipart file part), a surrounding (alone, between ordinary words, several top-level elements, nesting, comments, CDATA or character references) and an encoding (plain, percent, double percent, Base64 or mixed case). The same `--seed` and `--profile` always produce the same requests under the same stable names (`generated/<family>/<payload id>/<carrier>/<surrounding>/<encoding>`), so both builds receive one identical input plan. The command writes `before-generated.json`, `after-generated.json`, `generated-comparison.json` and `generated-comparison.md`, and compares every request with the detection comparison rules: any unintended difference fails, including a request the before build refuses and the after build lets pass. `--intended` names intended differences and `--before-file`/`--after-file` compare two saved snapshots without starting a stack. The default `--profile` is `full`, the complete generated set, for on-demand comparison; `--profile small` runs the ordinary-test subset. Payloads are synthetic and are only sent to the isolated throwaway gateway stacks; nothing is executed and no live target is contacted.

The ordinary Go tests replay the small profile against stored decisions: `TestGeneratedRequestsStoredDecisions` in `internal/app` reads `tests/generated_requests_small.json` and `tests/generated_requests_small_decisions.json` and fails on any differing decision, status, matched-rule set, decoded evidence or inspection state. `tests/generated_requests_test.py` (run by `go test ./...`) proves the committed plan is the generator's deterministic output and keeps its stored decisions in step. The complete profile runs only through `tests/compare-generated.py` on demand.

## Comparing protection across an update

`python3 tests/update_protection.py --previous-image <before> --candidate-image <after> --out <dir>` starts the previous image with an empty database, creates four policy shapes (the built-in basic protection, a policy that follows the community rules, one with every community rule chosen, and one with its own selection) on a web and an API application each, sends the recorded and generated request sets plus one stored sample request for every active official community rule, stores the decisions, updates the same installation with the documented `docker compose up -d --no-deps --wait app` command, and sends the same requests again. It writes one decision snapshot per policy for each side, `update-protection.json` and `update-protection.md`, lists every request refused before that passes after the update with the rule that is missing, counts the ordinary-request refusals before and after, and counts how many community rule sample requests matched their own rule before and after so a rule that lost its own refusal is named. `--feed-mode blocked` (the default) points the official feed host at the loopback address, `--feed-mode local` serves a prepared signed release directory from a local HTTPS fixture (`--feed-dir`, `--feed-cert`, `--feed-ca`, `--feed-key`), and `--feed-mode official` uses the real feed URL. `--profile full` (the default) runs every recorded and generated request and GoTestWAF; `--profile small --skip-gotestwaf` is the short form used by the update rehearsal in `tests/upgrade_rehearsal.py`, which runs it after the upgrade steps and fails when a refused attack passes, a pinned policy changes its stored rule set, a following policy does not keep All available, a community rule sample loses its own refusal, or a request is missing from either side. Exit status is 0 when the comparison is complete and every check passed, 1 when request names differ between sides or a check failed, and 2 on a usage or setup error. The self-test `tests/update_protection_test.py` runs under `go test ./...` without Docker.

Run the generated comparison for every change that lets a rule, a pass or a cache read less (owner rule, issue #1244), beside the recorded comparison in `tests/compare-detection.py`.

The regex pre-filter is checked rule by rule with values generated from each rule's own pattern: the same values must match the same rules with `SecRxPreFilter` On and Off. The ordinary test runs a deterministic sample of the active rules (`go test ./internal/app -run TestRxPreFilterGeneratedParitySmall`); the complete check over every active rule runs on demand with `AEGIS_RX_PARITY_COMPLETE=1 go test ./internal/app -run TestRxPreFilterGeneratedParityComplete -v`, which reports the rules its inputs do not reach.

## Comparing an inspection change before and after

`python3 tests/compare-inspection-change.py --before-image <before> --after-image <after> --out <dir>` produces both pull-request sections required for a change to how requests are inspected (#1266). It probes both images' capabilities once and passes the shared capability file to all three comparisons. It runs `tests/compare-speed-images.py` for the four normal-traffic request shapes, `tests/compare-traffic.py` for inspection-heavy and hostile traffic with normal visitors (graded against the committed pass-mark baseline; add `--long` for the full matrix), and `tests/compare-detection.py` for the full attack, legitimate and held-out sets on both images. `inspection-comparison.md` holds the paste-ready `## Speed, before and after` and `## Detection for each request, before and after` sections: each benchmark's own figures of both builds side by side, the stored-baseline grading, per-set request and difference counts, counts per compared field and an anonymous list of the differences to explain. The sections name no case; a subsection `Left out (not counted as passed)` lists every part an image did not support. The full per-case listing is written to `inspection-cases.md` and the named difference list to `inspection-differences.md` for private attachment. `--intended` passes the intended-difference file to the detection comparison; the command exits 1 on an unintended detection difference or a failed speed check and 2 on a usage or setup error.

## The first start as a new user

`python3 tests/new_user_path.py` (`make new-user-path`) runs the path a new user takes, start to finish, on a fresh and empty Docker. It reads its commands from `README.md`, `docs/getting-started.md` and `docs/updating.md` on every run, so a guide that is out of date fails the run: the one-line install with `latest`, `--version stable` and the guide's version tag; the first sign-in in a browser with the setup code, the first certificate and application, an ordinary request answered and the README's marked test request getting the block page after **Start blocking**; stop and start again, the update command the installer printed, the guide's backup command, a restore with the original keys, and the guide's removal; and no `ERROR` or `WARN` line in the application or database logs of the fresh `latest` installation. It needs Docker with Compose v2, `curl`, `openssl`, Node with the browser test dependencies (`npm --prefix tests ci`), network access to GitHub and ghcr.io, a private IPv4 address on the computer, and an empty Docker for its image tags: it removes the Aegis tag and `postgres:18-alpine` before each installation so every installation downloads them, like a new computer. Everything it creates is removed on exit; `--report <file>` writes the JSON report and `--http-port`, `--https-port` and `--management-port` move the published ports when the defaults are busy. `tests/new_user_path_test.py` is its self-test without Docker, run by `go test ./...`. No workflow runs it yet; #1305 proposed a nightly workflow but none was added.

## Dashboard assets

Build the dashboard with one command:

```sh
make dashboard
```

The generated files below are written by `npm run build` from the locked `web/package-lock.json` packages and are ignored by git; the Docker build generates them the same way:

- `internal/app/assets/app.js` — minified bundle compiled from `web/src/main.ts`
- `internal/app/assets/style.css` — copy of `web/src/style.css`
- `internal/app/assets/help.css` — copy of `web/src/help.css`
- `internal/app/assets/help.html` — generated from the topic files in `web/src/help-topics/` by `web/scripts/build-help.mjs`
- `internal/app/assets/index.html` — copy of `web/index.html`
- `web/src/help-topics.json` — the combined help catalogue the dashboard bundle and the browser tests read, generated from the topic files in `web/src/help-topics/` by `web/scripts/build-help.mjs`

Files that stay in the repository:

- `internal/app/assets/placeholder.html` and `internal/app/assets/placeholder.css` — the small placeholder page the management console serves until the dashboard is built, styled from the shared design tokens; the Docker build removes both files and the image checks refuse a release image that contains or serves the placeholder
- `web/index.html`, `web/src/` (including `style.css`, `help.css`, the help topics in `help-topics/`, one file per topic, and the activity view modules in `activity/`, one file per view), `web/scripts/build-help.mjs`, `web/package.json` and `web/package-lock.json`
- `docs/glossary.md` — generated from `web/src/help-topics/` by `node web/scripts/build-help.mjs --docs` and checked with `--check`; it stays committed as documentation

In a fresh copy without Node, `go build`, `go vet` and `go test` work and the console serves the placeholder page and its stylesheet. Every workflow that needs the real dashboard files builds them first from the locked packages.

Run `BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run applications` for the isolated Applications fixture after `make dashboard`. It serves the built assets and intercepts APIs with synthetic data; it does not contact a deployment. It checks effective component modes, CIDR scopes, routing/TLS states, search/filtering, scoped traffic, request-to-exception drafting and saves, missing data, stale navigation replies, escaping, responsive layouts and themes. Screenshots default to `/tmp/aegis-applications-ui`.

Verify the built image and its runtime constraints with Docker, Compose, Python 3, and OpenSSL:

```sh
make container-test
```

This builds `aegis-waf:verification` and runs `tests/container-smoke.py` against an isolated Compose project. It generates temporary secrets, binds random localhost ports, starts two replicas (including a platform-assigned UID) and a disposable PostgreSQL database, and verifies HTTP/TLS routing, shared sessions, CA connectivity, database outage/recovery, restart persistence, and graceful shutdown. A temporary Node HTTP server acts as the test upstream. Test containers, networks, volumes, and secrets are removed on exit; the application image is retained. No public ACME account or certificate is created.

### Verify the certificate-to-proxy browser flow

The browser suite provisions a real [Pebble ACME test authority](https://github.com/letsencrypt/pebble), PostgreSQL, two gateway replicas, and a test upstream in an isolated Docker network. It performs real HTTP-01 validation through the second replica, requests a certificate through the dashboard, and verifies HTTPS proxy responses against the issued certificate’s trusted test root. It also checks PEM errors, modal focus, input preservation, bounded/redacted traffic capture, draft/observe/block/disable/rollback workflows, offline replay, and responsive layouts. Pebble is used only by tests; production deployment remains one application image plus PostgreSQL.

```sh
npm --prefix tests ci
(cd tests && npx playwright install chromium) # or set BROWSER_EXECUTABLE
make browser-test
```

The suite generates temporary credentials and certificates, uses random localhost ports, and removes its test resources on exit. Screenshots are written to `/tmp/aegis-ui-review` by default. Real Let’s Encrypt staging/production issuance still requires your public DNS and port forwarding.

For a source-built deployment, use `docker compose -f compose.yaml -f compose.build.yaml up -d --build` after generating the secret files and setup code. This overlay uses `aegis-waf:local` and disables registry pulls.

Without `TEST_DATABASE_URL`, database integration tests are skipped. Shared-backend tests additionally require `TEST_REDIS_ADDRESS`; set `TEST_REDIS_PASSWORD` when authentication is required. Use the isolated commands below to exercise these paths.

## README maintenance

Keep implemented behavior separate from proposals, verify setup commands against Compose, and link detailed operations/API material rather than expanding the front page indefinitely. Use relative repository links, descriptive image text and real synthetic-data screenshots. The structure follows [GitHub README guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes), [Write the Docs](https://www.writethedocs.org/guide/writing/beginners-guide-to-docs/) and [GitHub diagram support](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams). Retake the screenshots with `make doc-screenshots` ([screenshot guide](screenshots/README.md)) and run `make docs-check` after editing documentation. A change that touches only documentation skips the code, database, browser and image checks and runs a light check instead (`python3 scripts/check-docs.py --root .` and `python3 scripts/changelog.py check`); `scripts/doc-only.py` holds the rule and the [contributor workflow](agent-workflow.md#documentation-only-changes) describes it.

Security regression and fuzz targets are documented in [inspection and telemetry](security-tuning.md). Run `go test ./internal/app -run '^$' -fuzz '^FuzzRequestBodyReplay$' -fuzztime=20s -parallel=2` for the bounded local fuzz check. MCP integration uses a real official-SDK client over TLS against an isolated database, without an external model.

## Application access with a real Authentik

`python3 tests/authentik-login.py --no-build` runs the [Authentik login guide](authentik.md) against the official Authentik 2026.11.1 server, worker and proxy outpost images on a private internal Docker network. It starts Aegis, PostgreSQL, Redis and two fixture applications, creates synthetic accounts and secrets, proves both setups and removes every container, network, volume and temporary file it creates. Build the image first (`docker build -t aegis-waf:authentik-verification .`, or pass `--image`), and expect the first run to pull about 2.3 GiB of Authentik images. The suite is manual or nightly and not a required merge check; `.github/workflows/nightly-authentik.yml` runs it every night.

## Shared counters, simulation and streaming regressions

```sh
# Full PostgreSQL/race/vet suite with a disposable authenticated Redis backend.
AEGIS_TEST_RATE_STATE_IMAGE=redis:8-alpine python3 tests/go-integration.py

# Run the same suite with the supported Dragonfly fixture instead.
AEGIS_TEST_RATE_STATE_IMAGE=docker.dragonflydb.io/dragonflydb/dragonfly:v2.0.0 \
  python3 tests/go-integration.py
```

The runner cleans up its own containers/network. These are test-only services, not new production requirements. CI's image job also supplies Redis alongside PostgreSQL. Tests cover cross-replica budgets, outage/recovery, capacity/TTL bounds, encrypted credentials, simulation receipt binding and rollback, unknown evidence, streaming-window matches, and active HTTP/1.1/HTTP/2/upgraded connections through rule/CIDR/TLS reloads.

The browser/Pebble flow also checks System settings, authenticated metrics, Web/SSE selection and selective CAPTCHA with cross-replica clearance. Its CAPTCHA answer access reads only the isolated test database/key; no production bypass endpoint is built into Aegis. Prometheus tests validate exposition, bounded labels, authentication, queue-independent counting and secret-free MCP success/error/panic events.

## Live page fixture

Run `BROWSER_EXECUTABLE=/path/to/chromium node tests/live-page-ui.cjs` (or `python3 tests/browser_suites.py run local-flow`, the suite name the workflow calls) after `make dashboard` and installing the test dependencies. It serves the built bundle against synthetic management API summary and event-tail responses and does not contact a real Aegis deployment. It checks status, figures, map, applications, trend, ranked lists and the request log at 1440, 1024, 820 and 390 px in light and dark themes; Simple and Analyst; incident, chip, map-pin, application and log filters; the search field and Escape; the time range; pause with its waiting count; Wall view; an open log row surviving updates; escaped names, paths and addresses; formula-safe CSV copy; reduced motion; and edge scenarios with 0, 1, 12 and 60 applications, 0, 1 and 100 countries, only LAN, only unknown locations, no location database and an unknown gateway location. Screenshots default to `/tmp/aegis-live-page-ux`; set `BROWSER_ARTIFACT_DIR` to override. The full browser/Pebble fixture separately verifies the live feed, map and log integration against a running replica.

## Community catalogue validation

Run `python3 scripts/build-rule-feed.py --check --sources` and `go test ./internal/app -run 'TestCommunityCatalogue|TestCatalogue'` after editing individual rule files; the committed release artifacts are refreshed centrally by the community feed rebuild PR after merges. The authoring guide is in [rules/community](../rules/community/README.md). Real-PostgreSQL tests cover atomic sync, conflicting revisions, pinned policy updates, multiple replicas and persistent removal of the default subscription. The browser suite exercises policy-owned all/individual/off selection and search, preserves an existing policy, and verifies enforcement on two replicas. See [rule contribution checks and review](rule-contributions.md).

## Adversarial resource exhaustion

`python3 tests/resource-exhaustion.py --short` builds the local image, starts an isolated Compose stack (PostgreSQL, an echo upstream, one default replica and one replica with a 128 MiB compiled-engine budget) on random localhost ports, and runs connection-, parser-, detection- and state-level attacks while sampling memory, CPU, goroutines, file descriptors and concurrent legitimate-client latency. It records one result row per attack with the limit that stopped it and whether it failed closed or reached the upstream; anything canary-marked that reaches the upstream is a finding. The short mode takes about three minutes; the default long mode waits long enough to observe the 60 s read and 90 s idle timeouts and the 100,000-entry rate and risk caps. `make resource-test` runs the short mode, and the [resource limits](resource-limits.md) page is the default reference for what each row should hit.

`python3 tests/flood-test.py --short` builds the local image and starts an isolated two-application stack to run single-address, distributed under-limit, distributed over-limit and mixed floods across IPv4/IPv6 and HTTP/HTTPS, with kept-alive connections or a new connection per request. Normal visitors use both applications while each flood runs, and every row records how many got through and how long they waited, attack responses, memory, CPU, open connections, database growth, lost access-log entries, recovery time and dashboard/API/MCP availability. It writes `flood-report.json` and `flood-report.md`; omit `--short` for the full 25-scenario matrix, and `make flood-test` runs the short mode. The capacity goals and measured results are in [Flood test and capacity](flood-results.md).

`python3 tests/traffic-benchmark.py --short` runs both traffic benchmarks on one isolated stack in about a minute with the nightly measurement windows: one inspection-heavy request (`json_fields` by default) per configuration and abbreviated hostile phases (`--short-windows comparison` shortens those windows for a paced comparison). `--short-workload` selects any of the six large-request kinds (`json_fields`, `form_fields`, `multipart`, `xml`, `graphql`, `base64`), repeatable or comma-separated, so short mode is not limited to JSON. The inspection benchmark sends legitimate bodies close to the 1 MiB inspection limit (JSON with many fields, forms, multipart, XML, GraphQL and Base64 values) with response inspection on across bundled, custom, community, API-contract and combined configurations, reporting requests per second per CPU core, p50, p99 and allocated bytes per request. The hostile-traffic benchmark streams the four normal visitor request shapes from their own client addresses while many-connection, malformed, slow-header, slow-body, expensive-rule and mixed attacks run, reusing the resource-exhaustion harness attacks and adding malformed-request and connection-churn streams. It reports normal visitors' correct share, p50/p99 before, during and after each attack, recovery time, Aegis CPU, memory and inspection reservations, attacker cost per request and per KB sent, and whether any Block-mode request passed without inspection. The default (or `--long`) is the full release mode: all six bodies for every configuration with four measured requests per cell and the full attack windows; `make traffic-benchmark` and `make traffic-benchmark-long` wrap the two modes, and the pass marks are in `tests/traffic_benchmark_baseline.json` (recorded baseline results are in [Performance measurements](benchmarks.md)). The nightly workflow reads its own pass-mark file, `tests/traffic_benchmark_nightly_baseline.json`, for the 4-processor GitHub-hosted runner class while the comparison-host marks stay unchanged; both files carry provenance fields, and the report names the effective marks, the host's processor count and where the marks come from. Visitor correctness, no restart and no uninspected Block-mode request are fixed hard conditions regardless of the baseline. To compare two images on the same computer, run `python3 tests/compare-traffic.py --before TAG --after TAG` (short mode; add `--long` for the full matrix and `--short-workload NAME` to choose the short-mode bodies); it probes both images' capabilities (`tests/image_capabilities.py`), gives both the same supported input, runs alternating before/after rounds with at least three pairs, controls each round with a fixed computation, records host load while each measurement ran, shows medians with their ranges, and writes `traffic-compare-report.json` and `traffic-compare-report.md` with before/after medians, ranges and percentage changes for every inspection row and hostile phase. A round whose control moves more than 10% is repeated up to three attempts; a round that stays disturbed ends as `disturbed` (exit status 3) rather than pass or fail. A configuration whose policy an image cannot build — for example the combined community-and-custom variant when the image lacks the community `selection` setting and its following policy already holds 100 rules — is left out on both builds and listed in the report, never counted as passed.

## Memory check before a release

`TEST_DATABASE_URL='postgres://user:***@localhost:5432/testdb?sslmode=disable' make memory-check` runs `TestPolicyChangeMemoryGrowth` against a production replica without the test compile seams. It applies 960 policy changes across 12 rounds, with policy-list and capacity reads, refreshes the snapshot and rests after each round with a forced garbage collection. The check fails when live heap (`HeapAlloc` after collection) grows more than 8 MiB between the first and the last rest. It writes no profiling endpoint into the product; set `AEGIS_MEMORY_PROFILE_DIR=/tmp/aegis-memory` to save heap profiles at the first and last rest for diagnosis. The same test can be run directly with `AEGIS_MEMORY_CHECK=1 go test ./internal/app -run '^TestPolicyChangeMemoryGrowth$' -count=1 -v -timeout 20m`.

## High-availability rehearsal

`python3 tests/ha-rehearsal.py --report /tmp/aegis-ha-rehearsal.json` runs the [high-availability reference deployment](../docs/high-availability.md) in an isolated Compose project — two replicas behind HAProxy, PostgreSQL, Redis and a fixture origin on loopback-published random ports with `*.example` hostnames — and records traffic impact, readiness, configuration staleness, logging loss and recovery time for each failure: killing one replica, interrupting PostgreSQL, restarting a replica while it is down, restoring PostgreSQL and stopping Redis with shared enforcement on. Build the image first (`docker build -t aegis-waf:ha-rehearsal .`, or pass `--image`), and have the fixture origin and load-balancer images present (`docker pull python:3.13-alpine haproxy:3.2-alpine`); the harness names any of the three it cannot find before it starts. The run takes about two minutes, contacts no external host once the images are present and removes its own containers, network and volume. `make ha-rehearsal` wraps the command.

## Dashboard contextual help

Each topic is one file in `web/src/help-topics/`, named with a numeric prefix that sets its order in the glossary, its topic id, then `.json`; the file defines the topic’s short explanation, longer detail, guide filename and exact dashboard captions. `web/scripts/build-help.mjs` combines the files at build time into `web/src/help-topics.json` for the dashboard bundle and the browser tests. The dashboard annotates authored labels/headings, leaving controls and their values intact; it does not rewrite request samples or logs. Prefer plain language, one or two short sentences for the callout, and more specific caveats in the detail. Avoid generic matches such as a user’s application name.

The build embeds `/help.html` and `/help.css` on the management listener. Callouts link to this local glossary in a new tab so an unsaved form stays open. Full configuration guides link to GitHub and need Internet access. These static help assets contain no installation configuration or request data.

After editing the catalogue:

```sh
make dashboard
node web/scripts/build-help.mjs --docs
node web/scripts/build-help.mjs --check
BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run help
BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run policies
```

To add a browser suite, create one new `tests/<name>-ui.cjs` file (or a `tests/<name>-ui/` folder with a `suite.cjs` entry); the workflow and the local complete run find it in sorted order without editing a shared list. State any requirement such as its own port or fixture in the suite's `aegis-browser-suite` header, and run the complete local set with `python3 tests/browser_suites.py run`. A split suite keeps one file per tested feature under its `features/` folder, run in numeric filename order against the shared fixture module.

The checker validates unique topics/captions, the presence of each linked repository guide, and matching generated Markdown/HTML. Browser tests cover keyboard focus, Escape, modal boundaries, checkbox safety, no API writes from help, unchanged form values, asynchronous form rendering, local links, dark mode, zoom and narrow layouts.
