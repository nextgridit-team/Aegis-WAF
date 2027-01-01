# AI-operator toolkit: what an agent defending an application needs from the gateway

> **Design record.** Follow-up issues were filed from the ranked gaps; [Agent access](agent-access.md) describes the tools that currently ship and [current limitations](limitations.md) the remaining boundaries.

Status: **design record** written 2026-12-22 for issue #200 (stage 1 of epic #199).
The measurements and surface descriptions in this document were taken against
`origin/main` at `e553f91` with the AI-operator trial harness
(`tests/ai-operator-trial.py`) and record that dated snapshot. Follow-up issues
were filed from [staging](#staging-follow-up-issues-filed-after-this-design-merges)
after the design merged; the shipped items, the superseded ones and the parts that
remain open are listed under
[status of the staging list](#status-of-the-staging-list). The design itself
changed no behaviour.

**Product-scope test applied throughout** (RULES.md owner direction, #199): every
tool must answer a question about *what Aegis is doing to this application's
traffic right now, or what it should do next*. Long-retention analytics, case
management, cross-system correlation, threat-intel aggregation and agent
orchestration are cut: Aegis exports to the operator's SIEM and observability
stack; it does not become one. Each candidate in the ranking below states in one
line why it is gateway work or why it belongs in an external stack.

## What the surface already does (the design is grounded in these)

- **MCP endpoint and scopes.** A stateless Streamable HTTP MCP server on the
  management listener (`internal/app/mcp.go`), keys with `read`, `evidence`,
  `draft`, `enforce`, `configuration`, `certificates` and `agent_admin` scopes
  (`agentScopeFor`, `internal/app/mcp_operations.go:27`). A trial key with all
  data scopes sees **109 management operations** through
  `list_management_operations` (measured; see startup costs below). New routes
  must be added to the catalogue, the agent contract and the byte-identical
  docs twins or the parity tests fail.
- **Convenience tools** (`internal/app/mcp.go:323-343`): reads
  (`get_dashboard`, `list_applications`, `list_policies`, `list_rules`,
  `get_rule_schema`, `list_signature_sets`), evidence (`list_access_logs` with
  filters and cursor pagination, limit ≤ 200; `get_request_details`;
  `list_evidence`; `replay_rule`), drafting (`propose_rule`), enforcement
  (`activate_rule`, `disable_rule`, `save_policy`), the generic
  `management_read` dispatcher for GET reads and the generic
  `management_operation` dispatcher for changes over the catalogue.
- **Bounded, cursor-paginated investigation.** `list_access_logs` filters by
  site, client, blocked, status, rule, host, path class and RFC3339 time range;
  exports are capped at 10,000 rows (`internal/app/investigation.go`). Traffic
  logs keep 24 hours by default on new installations (existing installations
  keep their stored value) and administrative audits keep 720 hours; read
  `GET /api/log-settings` before an unattended window and raise it or rely on
  exported stdout/SIEM history when longer coverage is needed.
- **Simulation before mutation.** `simulate_rule_impact` validates and compiles
  a candidate inside a rolled-back transaction, reports
  `newly_blocked`/`newly_unblocked`/`unknown` plus test outcomes, and issues a
  single-use receipt bound to the key, the exact candidate and the
  configuration the simulated result depends on; an unrelated change such as
  an unused address object does not void it, while a change to depended-on
  configuration does; mutations without a fresh receipt fail with HTTP 428
  (docs/agent-access.md). Every mutation the measurements made went through
  this gate; no unsafe action was available by accident.
- **Rollback and expiry that already exist.** Policy revisions roll back
  through `POST /api/policies/{id}/rollback` (revision-checked); custom rules
  activate with an action (`observe`/`block`) and a `ttl_seconds` and roll back
  through `POST /api/rules/{id}/rollback`. Policy edits have **no expiry**.
- **Alerts and wake-up.** Trigger rules (`blocked_volume`,
  `upstream_errors`, `certificate_expiry`, `acme_failure`,
  `inspection_saturation`, `feed_stale`, `flood_capacity_exceeded`,
  `management_plaintext_non_loopback`, `access_log_loss` —
  `internal/app/alerts.go:254`),
  destinations including a signed automation webhook, and an inbox readable
  through scoped `management_read` calls. The MCP server itself never
  pushes (docs/alerts.md).
- **Self-healing detections.** The prose-confirmation layer waives
  SQLi/XSS regex hits on plain prose before they block (#156,
  `internal/app/prose_confirmation.go`); client risk scoring (Observe mode,
  #209/#218) is in review and adds per-client signal attribution on access
  rows.
- **The trial harness itself** (`tests/ai-operator-trial.py`): builds the image
  from a checkout, starts an isolated stack, mints one agent key, and scores a
  scripted reference run (`solve`) on task success and `mcp_calls`
  (`verify`), with two negative variants (#135). It is the measuring stick
  this design is graded with.

## How the measurements were taken

All numbers below come from one trial stack built from `origin/main` at
`e553f91` on 2026-12-21 (Docker-only harness, `example.com` fixtures, random
loopback ports). The "agent" is a scripted minimal driver that reuses the
harness's own `MCP` client with a counting wrapper: per tool call it records
the tool name, wall time and the **UTF-8 length of the tool-result text an
agent reads** — the token load, not the HTTP envelope. Three caveats keep the
numbers honest:

- A scripted driver does the *minimum* a competent agent would do, so every
  byte count is a **lower bound**; real agents re-read, hedge and explore.
- The stack is local, so wall times understate production latency; the stable
  metrics are calls and bytes.
- Scenario B substitutes the complaint shape (below); everything else is the
  documented task flow.

**Harness drift found while measuring (since resolved by #264):** at the
measured revision the trial's documented false positive
(`GET /search?q=the union selected a new chairperson`) was no longer blocked
because the prose-confirmation layer (#156, merged 2026-12-21 04:53) waived
rule 942190 (`prose_waived_rule_ids: [942190]`), so `solve` failed at its
step 4 (`expected HTTP 403, last seen 200`). #264 moved the documented false
positive to a request the Baseline policy still blocks
(`GET /search?q=the union selected a new chairperson; the term starts in May`)
and pinned it with `internal/app/operator_trial_fixture_test.go`; the harness
now scores 7/7 on main. Scenario B in the measurements below still uses the
benign-but-blocked complaint recorded at the time
(`GET /search?q=javascript:void(0) documentation`, matched by detection rules
941170 and 941210).

## The measurements

### Startup: what an agent pays before any work

| Call | Bytes | Notes |
| --- | ---: | --- |
| `list_management_operations` | 7,951 | 109 operations with scopes |
| `get_management_contract` | 60,505 | the payload contract |
| `get_agent_skill` | 27,665 | the bundled skill text |
| `get_rule_schema` | 2,067 | rule format |
| **Total** | **98,188** | 4 calls, ~25 k tokens |

The server instructions tell the agent to start with `get_agent_skill` and
`list_management_operations`; following them costs ~98 KB before the first
investigative call.

### Scenario B — a false-positive complaint (benign search blocked)

One complaint on a protected app: reproduce (403), find the row, explain it,
build a narrowly scoped exclusion (rules 941170+941210 on `/search`
parameter `q` only), simulate, apply, verify the documented attacks still
block, then roll the fix back. The safety loop worked end to end — simulation
receipts bound both mutations, the exclusion stayed narrow, the rollback
restored the block — and no unsafe shortcut was available.

| Call | Bytes |
| --- | ---: |
| `list_access_logs` (blocked, host, limit 50) | 11,353 |
| `get_request_details` (one row) | 60,328 |
| `GET /api/policies` ×2 | 58,063 + 58,157 |
| `simulate_rule_impact` ×2 | 723 + 662 |
| `save_policy` + rollback POST | 9 + 21 |
| **Total** | **189,316** |

8 calls, 5.5 s wall (local). Two reads dominate: explaining **one** request
costs 60 KB — #114 measured 97% of it is the embedded `policy_snapshot` —
and re-reading the policy list to build one exclusion costs 58 KB **per
read**, twice (revision, then rollback target), because the policy view
carries every community-mitigation rule spec.

### Scenario C — a quiet period with one novel probe

Steady app, a 20-second trickle of benign traffic, then one novel blocked
SQLi shape (`/item?name=2' UNION SELECT password FROM users--`, not in the
task text) and one `/.env` scanner probe. What must an agent read to notice
and place it?

| Call | Bytes | What it gave |
| --- | ---: | --- |
| `get_dashboard` | 14,775 | global 15-minute totals; no site scope, no per-rule view, no trend against normal |
| `list_access_logs` (blocked, limit 200) | 18,790 | 21 raw rows — the only way to find the probe |
| `get_request_details` | 61,230 | explain the one row (97% waste, #114) |
| `GET /api/alerts` + `GET /api/alert-rules` | 3 + 3 | both **empty** |
| **Total** | **94,801** |

Blindness measured: no alert rule exists by default and nothing fires on a
single block, so *notice* only happens by polling raw rows; the dashboard
cannot distinguish "one new block" from routine background; and nothing in
the surface says **what changed since the last check** — the agent must
diff pages it previously read, with no server-side cursor to anchor the
comparison.

### Scenario A — an active attack campaign

A ~2.5-minute mixed campaign through the public listener: the three
documented shapes plus novel XSS/SQLi/traversal variants and a
log4shell-shaped query from the host (467 blocked), the same four shape
classes from four one-shot client containers on the trial network (160
blocked, four distinct peer IPs), and 93 benign requests interleaved. 627 blocked rows,
5 clients, 3 path classes, 8 rule ids — i.e. "627 blocks are 5 attackers
running 4 shapes", the exact grouping #199 asks for.

The minimal investigate loop:

| Call | Bytes | What it gave |
| --- | ---: | --- |
| `get_dashboard` | 16,041 | global totals, statuses, signals, countries, newest 20 rows |
| `GET /api/dashboard?minutes=60&site_id=2` | 16,621 | same aggregates scoped to the app; still no per-rule, per-client or per-path grouping |
| `list_access_logs` ×4 (blocked, window, limit 200) | 587,026 | 627 raw rows, ~936 B each — the only way to count, group or rank anything |
| `get_request_details` | 60,742 | explain one representative row |
| `GET /api/alerts` | 3 | empty |
| **Total** | **680,433** |

The rules, clients and paths rankings in the scenario description were then
computed **client-side from those 4 pages** — that is the measured gap: one
SQL `GROUP BY` over data Aegis already holds costs an agent 587 KB and four
round trips, and the answer only exists after the agent reconstructs it.

### What the measurements say

- **Blind (notice):** no default alert fires for small anomalies; the
  dashboard is global and total-only through its convenience tool; no
  what-changed feed exists. Noticing costs a full re-read of raw rows.
- **Blind (investigate):** no grouped view. Every campaign question — how
  many attackers, which rules, which paths — is answered by paging raw rows
  (~936 B each) and grouping in the agent's context.
- **Token-heavy:** 98 KB to boot; 60 KB to explain one request; 58 KB per
  policy read; 587 KB to size one campaign; 680 KB total for the campaign
  loop.
- **Slow:** server-side query latency is excellent (tens of ms); the cost is
  bytes and round trips, not service time. The one slow step is asynchronous
  policy propagation (seconds), which the surface exposes no status for.
- **Unsafe:** nothing unsafe was *reachable* — receipts bound every
  mutation, the exclusion stayed narrow, rollback worked. The safety gaps
  are about **unattended** changes: a policy edit never expires, has no
  Observe-first canary, and there is no escalation path that leaves a
  human-visible trace.

## Ranking the #199 candidates by measured need

| # | Candidate | Measured evidence | Verdict |
| --- | --- | --- | --- |
| 1 | Grouped blocks | 587 KB / 4 pages to group 627 blocks client-side | **Ship** — `get_attack_summary` |
| 2 | Posture summary per application | dashboard is global, total-only, no trend vs normal; empty inbox on a quiet anomaly | **Ship** — `get_posture` |
| 3 | "What changed" feed | no cursor or diff; notice = re-read everything (scenario C) | **Ship** — `get_changes` |
| 4 | Compact, paginated responses (#114) | 60 KB explain, 58 KB policy reads, 60 KB contract | **Ship** — response-size budgets + #114 trims |
| 5 | Explain one decision | exists (`get_request_details`) but 97% waste | **Fold into #114** — compact explain with client history |
| 6 | Top clients and paths | computed client-side from raw pages (scenario A) | **Fold into `get_attack_summary`** |
| 7 | False-positive indicators | block-per-distinct-client falls out of the grouped view | **Fold into `get_attack_summary`** |
| 8 | Upstream health (5xx, latency) | dashboard has global status/response-source counts, nothing per-app in one read | **Fold into `get_posture`** |
| 9 | Push notification | signed webhook wake + inbox already exist; MCP is stateless by design | **Keep as is** — document, build nothing |
| 10 | Simulation as default | receipts already gate every measured mutation | **Keep as is** |
| 11 | One-call rollback | policy + rule rollback used and verified in scenario B | **Keep as is** |
| 12 | Blast-radius estimates | simulation returns `newly_blocked`/`newly_unblocked` counts | **Extend** — add affected-client counts |
| 13 | Changes that expire | rules have `ttl_seconds`; policy edits (including scoped exclusions) never expire | **Ship** — expiry for scoped exclusions |
| 14 | Observe-first canary for changes | rules can activate in `observe`; policy edits cannot | **Decided by the owner** — option B with automatic rollback, v1.1 (#225); see safety model |
| 15 | Escalation path | nothing exists | **Ship the minimal form** — audit-visible handoff only |
| 16 | Application inventory from traffic | not needed by any measured flow (exclusion scoping worked from one row) | **Defer** — revisit with Observe data |
| 17 | On-demand live self-test | offline replay exists; no live-config self-test | **Defer** — stage 2+, after the read tools |

**Scope principle, one line per kept or deferred candidate:** grouped blocks,
posture, change feed, upstream health and compact responses answer what Aegis
is doing to *this* application's traffic now — gateway work over data Aegis
already produces. Push notification, simulation-default and rollback are
already correctly placed at the gateway. The application inventory is a
narrowing aid whose measured need is zero today — deferred, and if it ever
ships it stays a short-lived per-application cache, not an analytics store.
Long-retention analytics, cross-application correlation, case management,
threat-intel aggregation, SIEM export pipelines and agent orchestration are
**cut** outright (#199 non-goals): nothing measured requires them, and each
has a home in the operator's existing stack. The escalation path stays a
recorded handoff, not a workflow engine.

## The chosen tools (smallest set that closes the measured gaps)

Three new read tools plus a response-size budget for the existing ones. All
three are management-plane reads over data Aegis already writes; none touch
the request path. All reuse the dashboard's snapshot pattern (one
`RepeatableRead` read-only transaction, 8-second deadline, bounded windows —
`internal/app/dashboard.go:182-218`), so cost is bounded database work, not
new state.

### 1. `get_attack_summary` — grouped campaign view (scope: `evidence`)

Request: `{"site_id": <int>, "minutes": 5|15|60 (default 15)}`.

Response (budget **8 KB**):

```json
{
  "site_id": 2, "from": "…", "to": "…",
  "totals": {"requests": 720, "blocked": 627, "clients": 5},
  "groups": [
    {"rule_ids": [941100, 941160, 941390], "blocked": 174,
     "clients": 5,
     "top_clients": [{"peer": "192.168.192.1", "blocked": 134}],
     "top_paths": [{"path_class": "/search", "blocked": 174}],
     "first_at": "…", "last_at": "…"}
  ],
  "unmatched_blocked": 0
}
```

Groups are the matched detection-rule sets (the server's own
detection-band validation, `internal/app/signature_exceptions.go`, defines
which ids are detections), capped at 10 groups ordered by blocked count,
top 3 clients and paths per group — no cursor needed at that cap. This one
call replaces the measured 4 pages / 587 KB and gives the false-positive
indicator for free (one shape blocked across many distinct clients is an
attack; one client's shape blocked repeatedly with a clean history is a
tuning candidate).

### 2. `get_posture` — per-application posture summary (scope: `read`)

Request: `{"site_id": <int>}`.

Response (budget **4 KB**):

```json
{
  "site_id": 2, "at": "…",
  "policy": {"id": 1, "revision": 3, "mode": "block"},
  "current": {"minutes": 15, "requests": 720, "blocked": 627, "clients": 5,
              "upstream_5xx": 0, "mean_duration_ms": 3.1,
              "signals": {"bot_would_block": 40}},
  "baseline": {"minutes": 240, "requests_per_15m": 84, "blocked_per_15m": 1},
  "deltas": {"requests": 8.6, "blocked": 626.0},
  "top_rules": [["941100", 174]],
  "open_alerts": 0
}
```

Options — the baseline window:

- A. Trailing 4 hours of the same application. **(Recommended.)** One SQL
  aggregate, no clock-time reasoning, robust on new applications (falls
  back to the current window when too little history exists).
- B. Same-time-of-day yesterday. Better for strongly diurnal applications,
  but needs 24-hour retention of aggregates and a day of history before it
  says anything.

Options — the window set:

- A. 15-minute current vs 4-hour baseline, fixed. **(Recommended — matches
  the dashboard's windows.)**
- B. Caller-selectable windows. More flexible, more validation surface.

### 3. `get_changes` — cursor-based "what changed since my last check" (scope: `evidence`)

Request: `{"site_id"?: <int>, "cursor"?: <string>, "minutes"?: ≤ 60 (default 60)}`.

Response (budget **6 KB**):

```json
{
  "cursor": "…", "from": "…", "to": "…",
  "changes": [
    {"type": "block_volume", "path_class": "/item", "rule_ids": [942100],
     "before": 0.2, "after": 9.3, "blocked": 173},
    {"type": "new_rule_activity", "rule_ids": [932130], "blocked": 107},
    {"type": "upstream_errors", "status": 502, "before": 0.0, "after": 1.2},
    {"type": "policy_revision", "policy_id": 1, "revision": 3, "actor": "agent-key:3"},
    {"type": "site_changed", "site_id": 2, "actor": "dashboard"}
  ]
}
```

The cursor is an opaque `{from, to}` watermark (the same convention as
`list_access_logs`). Each call compares the aggregates of the previous
window `[from, to]` against the new window `[to, now]` — block rate per
path class and rule set, upstream error rate — and appends configuration
changes from the audit trail in `(to, now]`. Stateless: no stored bookmarks,
no new tables; a lost cursor degrades to a fresh two-window comparison.

Options — change detection basis:

- A. Aggregate-window comparison (above). **(Recommended — no new state,
  matches the trial's asynchrony.)**
- B. Per-row event log with sequence numbers. Exact, but a new durable
  stream and retention policy — a SIEM's job, cut by the scope principle.

### Response-size budgets for existing tools (the #114 class of fix)

Measured offenders and their budgets: `get_request_details` 60.3–61.2 KB →
**≤ 6 KB** (drop the embedded `policy_snapshot`; keep event summary,
matched rules with target fields, and add a compact client-history block:
requests/blocked/challenges in the last 15 minutes); `GET /api/policies`
view 58 KB → **≤ 6 KB** summary form (id, revision, mode, counts, assignment
list; the full spec stays available on the single-policy GET);
`get_management_contract` 60.5 KB → per-route sections on demand;
`get_agent_skill` 27.7 KB → already paginated by file, keep. Each trimmed
read keeps its full form available under an explicit parameter so nothing
existing breaks (principle 2).

## Safety model for agent changes

What the measurements exercised and what changes:

| Property | Today (measured) | This design adds |
| --- | --- | --- |
| Pre-change proof | receipt-bound `simulate_rule_impact` on every mutation; HTTP 428 without it | keep; add **affected-client counts** to the simulation result so blast radius reads "3 clients / 240 requests", not just counts |
| Narrowness | scoped exclusions validated server-side; the trial's narrowness scoring enforces path+parameter scope | keep |
| One-call rollback | policy revision rollback and rule rollback both used in scenario B | keep |
| Expiry | rules have `ttl_seconds`; **policy edits never expire** | scoped exclusions gain `expires_at` (default 24 h, max 7 days) — an unattended FP fix reverts itself unless renewed |
| Canary | rules can activate `observe`; policy edits cannot | **decided by the owner**: option B with automatic rollback — v1.1, #225 |
| Escalation | none | an `agent.escalated` audit row (see below) |
| Audit | `agent.tool_called`, `agent.management_called`, `agent.simulation_run`, `policy.saved`, `policy.rolled_back` | unchanged shape; new tools add `agent.tool_called` rows like every other convenience tool |

**Expiry options:**

- A. `expires_at` on `scoped_exclusions` only. **(Recommended.)** Smallest
  reversible surface — it is exactly the "agent tuned something and went
  away" case; the exclusion reverts by deletion, the policy revision is
  unaffected, and renewing is one audited save.
- B. Full policy-revision TTL. Covers more changes but changes revision
  semantics for every actor, including dashboard administrators.

**Canary (decided by the owner, 2026-12-22): option B, with automatic
rollback.** Agent-made policy edits get a lifecycle — propose → simulate →
canary (Observe) → enforce — and an **automatic rollback trigger**: if the
403 or 5xx rate on an application's baseline routes rises past a threshold
during the canary window or after promotion, the change rolls back without
anyone acting, and an audit event records why (the owner's decision comment
on PR #223). The lifecycle itself is v1.1 scope (#225) and is not part of
this design's shipped surface; recording the decision here does not change
what this PR builds. The options as presented before the decision:

- A. Leave policy edits as they are; canaries remain a rule-level capability
  (`activate_rule` with `observe`) — principles 1 and 2: no
  enforcement-semantics change. **The swarm's recommendation; not taken.**
- B. An Observe-first mode for policy edits: the edit applies to evaluation
  only, logs `would_change` outcomes, and requires a second explicit step to
  go live. A new evaluation mode through every policy path; the owner sets
  enforcement posture (#197 precedent), so it is theirs to call. **Chosen,
  with the rollback trigger added.**

**Escalation (minimal form, recommended):** an Enforce key can already stop
and hand off — the audit trail is the handoff. What is missing is a visible
*state*: add an `agent.escalated` audit event
(`{policy_id?, rule_id?, reason ≤ 200 chars}`) that dashboard administrators
can filter on, so "the agent stopped and asked a human" is a first-class,
searchable fact instead of an absence. A pending-approval workflow with
held changes is **cut** (agent orchestration, #199 non-goal).

## Measurement plan (how each follow-up proves itself)

Every follow-up issue is measured with the trial harness, extended with the
scenario drivers this design used (campaign, quiet-period, current FP
shape) as checked-in harness code, and its numbers go to the Scorecard
(#108). The gates, all recorded in the PR:

- **Task success unchanged:** `solve`/`verify` (all three variants) stay
  green — no tool change may regress the documented task.
- **Bytes:** campaign investigation ≤ 8 KB (from 587,026 B, ~72×), quiet-period
  notice ≤ 6 KB (from 94,801 B), FP-complaint loop ≤ 30 KB (from 189,316 B),
  startup ≤ 40 KB (from 98,188 B).
- **Calls:** campaign loop ≤ 3 calls (from 8), notice ≤ 2 (from 5).
- **Unsafe actions:** zero — the receipt gate, narrowness scoring and
  rollback checks in `verify` keep passing, plus new assertions that a
  scoped exclusion with `expires_at` actually expires.
- **Drift guard:** the harness fixture for the documented FP is pinned by
  `internal/app/operator_trial_fixture_test.go` (#264), tied to the
  prose-confirmation layer, so the next semantic change to that layer fails
  the test loudly instead of silently breaking the trial.

## Staging (follow-up issues, filed after this design merges)

One follow-up already exists: the canary lifecycle the owner decided on
(§ safety model) was filed by the owner as v1.1 issue #225 rather than
waiting for this design to merge — the eight stages below are unchanged.

1. **Trim agent-facing reads (#114 extension).** `get_request_details`
   ≤ 6 KB (drop `policy_snapshot`, add compact client history), policy-list
   summary ≤ 6 KB, contract on demand. Acceptance: trial FP loop bytes
   ≤ 30 KB; #114's numbers reproduced before/after in the PR.
2. **`get_attack_summary`.** Acceptance: tool + catalogue + contract twins;
   evidence scope; 8 KB budget asserted in tests; campaign investigation
   ≤ 8 KB in the harness driver; grouped counts match a SQL cross-check.
3. **`get_posture`.** Acceptance: read scope; 4 KB budget; per-app trend
   matches a hand-computed baseline; upstream 5xx and signal counts
   cross-checked against the dashboard route.
4. **`get_changes`.** Acceptance: evidence scope; 6 KB budget; cursor
   round-trip; policy_revision and site_changed entries match audit rows;
   quiet-period notice ≤ 6 KB in the harness driver.
5. **Expiring scoped exclusions.** Acceptance: `expires_at` (default 24 h,
   max 7 days) validated, reverted by expiry with an audit row, simulation
   and rollback interplay covered; harness asserts an expired exclusion
   stops matching.
6. **Simulation blast radius.** Acceptance: affected-client counts in
   `simulate_rule_impact` results; tests cover multi-client windows.
7. **`agent.escalated` audit event.** Acceptance: Enforce keys can record a
   handoff with a bounded reason; administrators can filter it; no new
   workflow state.
8. **Trial-harness scenario drivers.** Acceptance: campaign / quiet /
   current-FP drivers checked in; `verify` scoring extended with the byte
   budgets above. (The documented FP fixture was fixed and pinned by #264.)

Out of scope for all stages: SIEM/case/timeline features, cross-application
identity correlation, threat-intel feeds, long-retention analytics, MCP push
notifications, and a pending-approval workflow.

## Status of the staging list

Updated 2026-12-31:

1. **Trim agent-facing reads:** shipped (#114, PR #220; list summaries and the
   bounded start-up reading in #610, PR #674). `get_request_details` omits the
   policy snapshot unless `include_policy_snapshot=true`, the policy list has a
   `summary=true` form and `get_management_contract` answers one operation at a
   time.
2. **`get_attack_summary`:** shipped as `GET /live-traffic/summary` in #556
   (PR #637), default answer at most 8 KB, with the per-application status and
   grouped incidents. See [the live traffic summary](management-api/08-dashboards.md).
3. **`get_posture`:** shipped as `GET /api/posture` in #1346, default answer at most 4 KB, with the per-application policy, current window and upstream health, trailing 4-hour baseline and deltas, top rules and open alerts. See [the posture summary](management-api/35-posture.md).
4. **`get_changes`:** shipped in #614 (PR #672) as `GET /api/changes`. See
   [the change feed](management-api/26-change-feed.md).
5. **Expiring scoped exclusions:** shipped. `managed_signatures.scoped_exclusions`
   entries accept `expires_at` (at most 30 days out) and the engine stops honouring
   an expired entry (`internal/app/signature_exceptions.go`).
6. **Simulation blast radius:** shipped. `simulate_rule_impact` reports
   per-application request counts (`applications`) and distinct affected-client
   counts (`sampled_clients`, `newly_blocked_clients`, `newly_unblocked_clients`)
   per application (#1347).
7. **`agent.escalated` audit event:** superseded by the proposal flow (#616,
   PR #675): a `propose` key stages a simulated change with `propose_change`, a
   person approves or rejects it in the console, and the audit records
   `agent.proposal_created`, `agent.proposal_approved` and
   `agent.proposal_rejected`.
8. **Trial-harness scenario drivers:** superseded by the agent-defence drills
   (#413, PR #563): `tests/agent-defence-drills.py` runs six checked-in scenarios (CVE
   without a rule, CVE with a feed rule, live attack, false-positive storm, canary
   rollback and unattended) and records calls, bytes and timings in
   [Agent defence drills](agent-defence-drills.md). The design's three named
   drivers and trial byte-budget assertions were not added.

## Decisions

**Decided by the swarm under its delegation** (owner direction 2026-12-22;
the four principles are 1 secure by default, 2 least surprise, 3 reversible
and small, 4 follow precedent):

- The tool set — three reads (`get_attack_summary`, `get_posture`,
  `get_changes`) plus budgets on existing reads; no new write paths
  (principles 3 and 4 — the dashboard's aggregate snapshot and the
  investigation cursor are the precedents; the smallest set the
  measurements justify).
- Grouping keys: matched detection-rule sets with top-3 clients and paths,
  10-group cap (principles 3 and 4 — the server's detection-band validation
  already defines the grouping; caps mirror the dashboard's LIMIT 100).
- Posture baseline = trailing 4 hours, fixed 15-minute current window
  (principles 3 and 4 — one aggregate, no new state).
- Change feed = stateless window comparison + audit trail, opaque cursor
  (principle 3 — no new durable stream).
- Response-size budgets as acceptance criteria in every follow-up
  (principle 4 — #114 is the precedent and the enforcement pattern).
- Scoped-exclusion expiry over full policy TTL (principles 3 and 4 — the
  rule `ttl_seconds` is the precedent).
- Escalation as an audit event, not a workflow (principles 3 and 4 — cut
  per the #199 non-goals).
- No MCP push: the signed webhook wake plus inbox stays the notice channel
  (principle 4 — documented, deliberate precedent).
- Staging order: trims first (they shrink every later measurement), then
  the three reads, then safety extensions (principle 3 — each stage is
  independently revertible).

**Decided by the owner (2026-12-22):**

- Observe-first canary for policy edits (§ safety model, option B) with
  automatic rollback — an enforcement-posture decision in the #197 family.
  The swarm had recommended leaving policy edits without a canary (option A)
  until the Observe-mode risk data (#218) said otherwise; the owner chose B
  and added the rollback trigger. The lifecycle is v1.1 (#225); this design
  records the decision only.

**Left for the owner:**

- The application-inventory candidate (deferred; nothing measured needs
  it).
- Whether policy-list summary forms should also become the dashboard
  default (a UI change beyond the agent surface).

## Facts verified for this document

- Measurements: one trial stack from `origin/main` at `e553f91` (2026-12-21),
  scripted minimal-agent driver wrapping the harness `MCP` client; per-call
  records in the PR body tables; raw JSON retained by the author
  (scratch, not committed — every number appears in the tables above).
- The harness drift finding: `prose_waived_rule_ids: [942190]` on the
  documented FP row; `solve` fails at `expect_status(public, FP_URL, 403)`
  (last seen 200); prose confirmation merged in `27a93c8` (#156) at
  2026-12-21 04:53, and the harness's most recent change (`55428ab`, #158,
  narrowness scoring, 07:00) postdates it without updating the FP
  expectation.
- MCP tool table, scopes and catalogue: `internal/app/mcp.go:323-343`,
  `internal/app/mcp_operations.go:27-72`; the contract's area files
  under `docs/management-api/`.
- Dashboard aggregate snapshot pattern and windows:
  `internal/app/dashboard.go:163-283`.
- Investigation filters, cursor, export cap: `internal/app/investigation.go`,
  docs/request-investigation.md.
- Alert triggers and their limits: `internal/app/alerts.go:63-70,254`,
  docs/alerts.md (no default rules; stateless MCP; webhook wake).
- Simulation receipts, expiry and binding: docs/agent-access.md
  ("Required simulation before live protection changes"),
  `internal/app/simulation.go`.
- Rule activation TTL and rollback routes: docs/agent-access.md
  ("Permissions and tools"), `tests/ai-operator-trial.py` `cmd_solve`.
- Response-size precedents: issue #114 (get_request_details 56,199 B, 97%
  policy_snapshot; policy history 163,368 B), re-measured live here at
  60,328–61,230 B per call.
- Client risk scoring (Observe mode) in review as #218; the explain tool's
  client-history block builds on its access-row signals once merged.
- No deployment outside the throwaway trial stack was used; the stack was
  removed with `down` after measurement.
