# Release gate rehearsal

Procedure version **5** (2026-12-31). Applies to any named Aegis-WAF release.

This is the reproducible operator check for a published image: it starts the
image by digest in disposable Compose projects, exercises the minimum set of
behaviours an operator depends on, and records what was observed. It is
deliberately narrower than the [verification evidence](verification.md) that
backs a development change — it answers "does this published artifact still do
the things we tell operators it does", not "is the current source correct".

The executable halves live in the repository, so the procedure and the checks
cannot drift apart:

| Artifact                        | Purpose                                                                                                                          |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `tests/release-rehearsal.py`    | Installs the image by digest and drives provenance, protection, backup/restore, upgrade/rollback, real-data upgrade, metrics and the agent boundary |
| `tests/upgrade_rehearsal.py`    | Fills a v1.0 installation through its API, upgrades it to the candidate, compares objects and request decisions, tests an interrupted first start, the old image and the documented restore; runs the short form of `tests/update_protection.py` |
| `tests/update_protection.py`    | Compares the four stored policy shapes across the documented update on the recorded, generated and per-rule community sample request sets, with the missing rule for each lost refusal |
| `tests/rehearsal-mcp/main.go`   | Drives the MCP agent surface with real bearer keys (`read`, `scoped`, `receipt`)                                                 |
| `tests/ai-operator-release-trial.py` | Runs the six operator tasks with a real model through the bundled skill and MCP tools, compares with the previous release |
| `docs/operator-verification.md` | This procedure: the steps, the expected results and the known ceilings                                                           |

## Recorded rehearsal

Two full runs at procedure version 1 and one at procedure version 2, against
the same published image:

| Field                              | Value                                                                                                                                 |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Image (pinned by digest)           | `ghcr.io/nextgridit-team/aegis-waf@sha256:1c575c8b4025d5dae489daa06f6912abd521b80750da824badfdc783ae3b2f31`                           |
| Source revision label              | `95885f151e20be6df8adbe0313be1704fbad82b2`                                                                                            |
| Source label                       | `https://github.com/nextgridit-team/Aegis-WAF`                                                                                        |
| Image build time                   | `2026-12-08T18:31:08Z`                                                                                                                |
| Publishing workflow run            | `https://github.com/nextgridit-team/Aegis-WAF/actions/runs/48125519063`                                                               |
| Previous release (rollback target) | `ghcr.io/nextgridit-team/aegis-waf@sha256:0d8100e73fb8a483e213b19f085d8d245cee7c245b3924120f7041dbd5092e9c` (revision `8d59851ef891`) |
| v1 run windows                     | `2026-12-09T01:36:09Z` – `01:38:59Z` and `2026-12-09T01:40:17Z` – `01:43:06Z`; each recorded 48/48. The document and the pull request each carried one of the two windows, which read as a contradiction — both are recorded here instead of one being silently corrected |
| v2 run window                      | `2026-12-20T23:27:37Z` – `23:29:59Z`                                                                                                  |
| v2 checks                          | 51 passed, 0 failed (three new serving-image assertions, one per swap)                                                                 |
| Report file                        | `--report` path of your run (JSON, contains every check and its detail)                                                               |

Fixtures used by those runs: one site (`rehearsal.example.com`) with a self-signed
P-256 certificate generated for the run, one upstream container on the project
network, and one synthetic rule. No external host is contacted and no live
deployment is read or modified.

Procedure version 3 adds section 8 (the real-agent operator trial). Procedure
version 4 updates the protection fixture to create its application without a
policy assignment, reports command output and container log tails on a failed
step, and pulls either image when missing. A full procedure version 4 run on
2026-12-29 (`15:51:27Z` – `15:53:28Z`) passed 51 of 51 checks with
`ghcr.io/nextgridit-team/aegis-waf@sha256:43ba7186836f9213a7ec70633338314be81cde6f305f10233e783717defdf91e`
(v1.0.1-rc1, revision `cc784940b79b`) as candidate and
`ghcr.io/nextgridit-team/aegis-waf@sha256:208ea1c88479bc8bcbc94bd69394bb9fa69e15f51879fb269e32353ccf483692`
(v1.0.0, revision `fa55e9ea8a51`) as previous. Procedure version 5 adds the
real-data upgrade rehearsal in section 5: it fills the previous release through
its own API, upgrades a copy with 100,000 access records and captured evidence,
compares every management object and request decision, kills a first start
while schema migration waits on the `access_logs` lock, starts the old image on
the upgraded database, and restores the backup by the steps in
[updating](updating.md#go-back-to-an-earlier-version). The section 8 real-agent
trial has no recorded run yet; each release keeps its trial report with the
release notes for the next release's comparison.

## Prerequisites

- Docker Engine with Compose v2, a Go toolchain, `python3`, and `openssl`.
- Pull access to the published package (`docker login ghcr.io`); the script
  pulls the candidate and previous images itself when they are missing.
- Roughly 4 GiB of free disk for two image sets and four throwaway databases.
- Nothing else. The rehearsal generates its own setup code, administrator
  password, encryption key, certificate and rule fixtures.

## Run it

```sh
python3 tests/release-rehearsal.py \
  --image   'ghcr.io/nextgridit-team/aegis-waf@sha256:<digest>' \
  --previous 'ghcr.io/nextgridit-team/aegis-waf@sha256:<previous digest>' \
  --workflow-url 'https://github.com/nextgridit-team/Aegis-WAF/actions/runs/<run>' \
  --report /tmp/aegis-rehearsal.json
```

`--skip-upgrade`, `--skip-upgrade-data`, `--skip-restore` and `--skip-mcp` exist
for a partial check while iterating; a release gate needs the full run. The
upgrade-data step sends 100,000 access records by default; pass
`--upgrade-records N` with a smaller count for pull-request iteration. The
script pulls the candidate or previous image when its digest is missing locally.
When a step fails, it prints the command's error output and the last log lines
of the containers in that step's Compose project. The script exits non-zero if
any check fails and always removes the containers, networks and volumes it
created (by Compose project label), then deletes its temporary directory.

A named release also runs the real-agent AI-operator trial in section 8 against
the same candidate image before the release tag is pushed.

Pin `--image` by digest, never by tag. A tag is a moving pointer: the whole
point of the exercise is that the bytes you validated are the bytes operators
pull.

## What each check proves

### 1. Provenance

`docker image inspect` on the pinned digest (the script pulls the image first
when it is missing locally), compared against the labels baked in at build
time. Expect: the digest resolves to itself through `RepoDigests`;
`org.opencontainers.image.revision` is a 40-character commit (not `local` or
`unknown`); `org.opencontainers.image.source` is the project repository; the
recorded workflow URL is a run on that repository.

This is the link between "what I tested" and "what the release published". A
row that resolves to a build with no revision label is not a release artifact.

### 2. Clean install and authenticated management

Fresh project, fresh volumes, fresh secrets from `scripts/bootstrap-secrets.py`.
Expect: `aegis-waf healthcheck` inside the container passes; an unauthenticated
request to `/api/policies` answers 401; `POST /api/setup` with the one-time
setup code returns 201; signing in returns a CSRF token and `/api/me`
reports the administrator created in that step; an unnamed host is not served
(421, `unknown hostname`).

### 3. Protection on a local fixture

Upload a self-signed certificate for `rehearsal.example.com`, create the site
against a fixture upstream container without an assigned policy
(`initial_policy_id: 0`), then create a synthetic rule that blocks one header
value and activate it as `block`. Creating the application without a policy
keeps the standalone rule path in effect: a new application otherwise receives
the built-in Observe baseline, and an assigned policy replaces standalone rule
activation. Expect: the matching request is 403, the same request without the
header is 200 with the fixture body, and the access log records the block
against that rule id.

The rule is synthetic and scoped to the fixture site, so this proves the
enforcement path (compile, activate, evaluate, log) without asserting anything
about the shipped rule catalogue.

### 4. Backup, restore and the deployment key

`pg_dump -Fc` of the running database plus `GET /api/config-export`, with the
deployment key copied out of the secrets directory — the dump alone cannot
recover encrypted columns. Restore into a new project's fresh volumes with
`pg_restore --no-owner --exit-on-error`, then start the app twice:

1. With a **different** deployment key: the replica must not serve. In the
   recorded run readiness and login both failed to answer at all, which
   satisfies "does not serve the restored secrets" — treat any 200 login as a
   failure of this check, not a curiosity.
2. With the **original** key: the fixture administrator can sign in, the site
   and rule are present, the audit log still contains `rule.activated.block`,
   and the restored replica still blocks and allows the fixture requests.

### 5. Upgrade and rollback

Start the **previous** published digest (pulling it first when missing) on
fresh volumes, complete setup, create a marker address object, then recreate
the app container with the candidate image on the same database, then with the
previous image again, then back to the candidate. Expect the marker to survive
every swap, each replica to become ready and serve management sign-in, and
every swap to be asserted against the container actually serving: the running
container's image ID and revision label must equal the pinned image the swap
intended, so a rollback demonstrably serves the previous revision. A rollback
that fails to serve upgraded data is a held decision for the owner, not
something to paper over.

The real-data upgrade rehearsal (`--skip-upgrade-data` omits it; default
100,000 access records, `--upgrade-records N` for a smaller pull-request run)
starts the previous v1.0 digest on fresh volumes and fills it through its
management API: certificates, address objects and groups, three applications
with headers, local protection and traffic capture, declarative rules, a
policy with every optional option block, baseline and custom community
selections, a second administrator with a second factor, read and configuration
agent keys, an OIDC provider with an application access gate, alert rules, a
channel and saved searches. It sends 100,000 ordinary requests through the
public proxy with captured evidence, takes a backup and a before snapshot, then
blocks a reader on `access_logs` and starts the candidate: the migration waits
for an `ACCESS EXCLUSIVE` lock on `access_logs`, a public request during the
wait answers 503, and the container is killed mid-migration; the schema stays
at 49. A clean start then finishes the migration to the latest schema in a few
seconds, answering requests during it, and the rehearsal compares every
management object (each difference named and classified as documented or
runtime; any unexplained change fails), stored row counts, sampled evidence,
100,000 pre-upgrade access rows and a fixed battery of ordinary and attack
requests (a refused attack may not become allowed). It then starts the old
image on the upgraded database (the v1.0.1 image serves and reads the data;
older builds can do this because they only check the schema versions they
know, so the docs require a restore before serving traffic), restores the
backup by the documented steps and checks the restored configuration, counts
and request decisions match before. The report records timing, lock details,
the interrupted start, every difference and the restore steps under
`upgrade_data`.

### 6. Agent boundary and the simulated receipt

With agent access enabled and one address object covering the project subnet,
three keys are issued — `read`, `read+configuration`, `read+enforce`. Each key
is used from a second replica that serves management over TLS, because remote
bearer authentication requires HTTPS:

- `read`: sees the read tools, has no enforce tool, reads policies and metrics,
  and cannot create a site.
- `read+configuration`: writes an address object, but a policy save is refused
  for lack of permission (the refusal must name a permission, not a payload
  error), and it is not reported as an enforce key.
- `read+enforce`: a live policy save without a receipt is refused with the
  simulation requirement; `simulate_rule_impact` on the same candidate returns a
  receipt; the save then applies exactly once and the reuse of that receipt is
  refused.

The boundaries those scenarios establish, as exercised on this digest:

| Credential            | Permitted                                                                     | Refused                                                                                       |
| --------------------- | ----------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Read-only key         | List/read tools, policies, metrics through the agent surface                  | Any mutating operation; enforce tools are not listed                                          |
| Read + configuration  | Read everything above, write configuration objects (address objects, groups)  | Saving a policy or anything the enforce scope owns; it is not reported as an enforce key      |
| Read + enforce        | The same as configuration plus live protection mutations with a valid receipt | A live mutation without a receipt, a receipt bound to a different candidate, a reused receipt |
| Administrator session | Everything the dashboard permits, including setup, accounts, certificates     | Nothing that the dashboard itself refuses; agents cannot create sessions, accounts or keys    |
| No credential         | The public proxy listeners only                                               | Management API (401), metrics (401), agent endpoint (no bearer, or plaintext off loopback)    |

Every agent operation runs the same handlers, validation, concurrency checks and
audit writes as the dashboard; an agent cannot read stored secrets or escalate
its own scope. The full scope catalogue is in the
[agent access guide](agent-access.md).

The simulation is given explicit synthetic payloads for the fixture host,
because captured traffic facts are unavailable to a key without the evidence
grant and an ineligible simulation issues no receipt.

### 7. Metrics and management isolation

Expect `/metrics` on the management listener to answer 401 anonymously, to
refuse a bearer key over plaintext from a non-loopback peer (403 — remote
scraping requires HTTPS), to serve `aegis_decisions_total` to that same key over
management TLS, and to serve the authenticated session with `Cache-Control:
no-store`. The public listener must proxy `/metrics` upstream and must never
expose gateway metrics.

### 8. Real-agent operator trial

Before pushing a release or release candidate tag, run the real-agent trial
described in [agent access](agent-access.md#operator-trial-harness) against the
candidate image digest:

```sh
AEGIS_TRIAL_MODEL=<model> AEGIS_TRIAL_MODEL_API_KEY=<key> \
  python3 tests/ai-operator-release-trial.py \
  --image 'ghcr.io/nextgridit-team/aegis-waf@sha256:<candidate digest>' \
  --previous-report /path/to/previous-release-report.json \
  --report /path/to/release-report.json
```

The person who runs the command supplies the model and its access: the model
name (`AEGIS_TRIAL_MODEL` or `--model`), the API key in
`AEGIS_TRIAL_MODEL_API_KEY` (never on the command line) and, when needed, an
OpenAI-compatible base URL in `AEGIS_TRIAL_MODEL_BASE_URL`. The key is never
stored in the repository or written to the report. The command starts its own
throwaway stack from the candidate image, runs six tasks through the bundled
skill and the stack's MCP tools — route and protect an application, explain a
blocked request, add a narrow exception, block an address for a limited time,
find out what changed, and undo a change — and prints JSON with pass or fail
for each task plus the calls, bytes read and refusals. Every harness request
targets the loopback trial stack, which is removed on exit.

Keep the report with the release notes. Pass the previous release's report to
`--previous-report`; the comparison lists any task that passed then and fails
now. The command exits non-zero when any task fails or any regression appears:
stop the release and fix it before tagging. The first release has no previous
report; once one exists, the comparison is part of the gate.

## Known ceilings and unsupported modes

- **Single-host Docker only.** The rehearsal assumes one host, published
  loopback ports and a Compose-defined database. Multi-replica behaviour,
  shared rate state and external PostgreSQL are out of scope; the agent checks
  reach the second replica only over its own published TLS listener.
- **Self-signed fixtures.** Certificates, the ACME client and expiry handling
  are covered by the [verification evidence](verification.md), not here.
- **No live origin.** The fixture upstream returns a fixed body. Proxy
  correctness against real applications, streaming, HTTP/2 and WebSocket
  behaviour are not exercised.
- **Encrypted-column continuity depends on the deployment key.** The rehearsal
  proves that the original key still serves and a different key does not.
  Key rotation is a deployment procedure, not a rehearsal step.
- **Rollback is one step.** The previous published digest is the only rollback
  target tested; older digests and schema-forward changes are the owner's
  decision per release.
- **`community_mitigations` is read-only in a round trip.** The read view of a
  policy expands each curated community rule into its full spec, which the save
  endpoint rejects as an unknown field set. Read-modify-write of a policy that
  has community mitigations must drop that key and re-enable mitigations
  explicitly; the rehearsal does exactly that and reports it rather than hiding
  it. See the held decision in the release notes.
- **The agent-key payload is one-time.** The rehearsal redacts issued keys in
  failure text; report files never contain a bearer value. The MCP driver takes
  its key from the `AEGIS_REHEARSAL_BEARER_KEY` environment variable rather
  than argv, so it is also absent from local process listings.

## Held decisions

Recorded for the release owner with the evidence above; the rehearsal does not
decide them.

1. Whether a named release should be gated on this rehearsal, and if so whether
   it runs against the published digest only, or also against the previous
   digest as the rollback target.
2. Whether the `community_mitigations` read/write asymmetry is fixed in the
   policy API, or documented as an editing constraint for operators and agents.
3. How long the recorded values in this document should be treated as current
   before the procedure must be re-run for the next release.

## Report and evidence hygiene

Use `--report` to keep the JSON report with the release notes. It contains the
digest, labels, workflow URL, per-check results and fixture counters. It does
not contain credentials: the setup code, administrator password,
encryption key, certificate material and issued agent keys are generated per
run, never printed, and replaced with `<one-time credential redacted>` in
failure text. Do not add environment-specific hostnames, peer addresses or
tokens to a report by hand.
