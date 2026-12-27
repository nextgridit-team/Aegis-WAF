# Agent defence drills: real-time CVE and live-attack scenarios over MCP

> **Measurement and design record.** The results below are dated measured runs; they are not a description of current tool coverage or a guarantee. Current agent setup is in [Agent access](agent-access.md).

Status: measurement and design record for #413. The five scenarios were measured on 2026-12-24 against the branch base `8ec035f`; the `live-attack` scenario was run again over Compose on 2026-12-25 with the shared summary of #556. The scenarios are checked in at `tests/agent-defence-drills.py`; this page records the measured runs and the ranked gaps filed from them. It ships the drills, results and issues, not new tools.

Every claim below is measured against the isolated drill stack with a scripted reference driver that uses only the documented MCP tools and the bundled agent skill (the same technique as the operator trial in [agent-access.md](agent-access.md)). The driver makes the minimum a competent agent would make, so calls and bytes are lower bounds; local wall times understate production latency.

## Method

- **Stack.** Each scenario boots a fresh isolated Compose stack: one Aegis replica, PostgreSQL and the synthetic echo-only sample application from `tests/fixtures/sample-app.js`, on random localhost ports. The network is placed in a documentation range (`198.51.100.0/24` or the next free slice of the three documentation ranges), hostnames are `*.example.com`, and every request stays inside the throwaway stack. Helper containers on that network act as distinct client peers.
- **Agent.** The scripted driver calls MCP tools with the same `agent-key:1` a person would hand an agent (scopes `read`, `evidence`, `draft`, `enforce`, `configuration`). Setup (sites, baseline assignments and, in the false-positive scenario, the earlier agent change) is arranged before measurement; the ledger is cleared at that point. Every call records wall milliseconds and the UTF-8 byte length of the tool result the agent reads.
- **Poll interval.** Scenarios 3–5 send traffic and then the agent's first scheduled poll runs ten seconds later (`--poll-seconds 10`). "Time to notice" and "time to mitigation" run from the first event (the proof-of-concept request, the announced CVE, the attack traffic, or the first blocked legitimate request) to the confirming step.
- **No model.** The reference driver is not an LLM; it does not show model-specific errors, only the surface's shape and the minimum steps. A model-driven trial would take more calls and more bytes.

Reproduce with Docker and Compose:

```sh
python3 tests/agent-defence-drills.py --list
python3 tests/agent-defence-drills.py --all --image aegis-waf:local --out /tmp/aegis-defence
python3 tests/agent-defence-drills.py --scenario live-attack --poll-seconds 10
python3 tests/agent_defence_drills_test.py   # no-Docker self-test run by go test
```

The harness builds one image when `--image` is omitted and removes it at the end; each scenario removes its own stack, helper containers, volumes and network. Scenarios: `cve-no-rule`, `cve-feed-rule`, `live-attack`, `false-positive-storm`, `canary-rollback`, `unattended`.

## Summary of the measured run

| Scenario                        | Time to notice (s) | Time to mitigation (s) | Tool calls | MCP bytes | Frictions | Failed calls | Outcome                          |
| ------------------------------- | -----------------: | ---------------------: | ---------: | --------: | --------: | -----------: | -------------------------------- |
| `cve-no-rule`                   |                  — |                   8.05 |         25 |   530,777 |         5 |            1 | Virtual patch blocked, rolled back |
| `cve-feed-rule`                 |                  — |                   2.39 |          8 |   348,992 |         4 |            0 | Community rule enabled for one app |
| `live-attack`                   |              10.27 |                  13.31 |         14 |   251,058 |         4 |            1 | Source blocked for one app       |
| `false-positive-storm`          |              10.02 |                  12.41 |         11 |   137,561 |         2 |            0 | Guard rolled back                |
| `unattended`                    |                  — |                      — |         12 |     1,423 |         3 |            0 | No wake path by default          |

Dashes mean the scenario has no notice or no mitigation: CVE scenarios start when the CVE is announced, not from traffic, and the unattended scenario has no agent running to notice or act. The `live-attack` row and scenario 3 below use the repeat Compose run of 2026-12-25 on the #556 branch (`--scenario live-attack --poll-seconds 10`); the other rows are the 2026-12-24 run.

## Scenario results

### 1. New CVE, no rule yet (`cve-no-rule`)

Three applications were created with neutral names and hostnames (`Portal`, `Docs`, `Build server`) on the baseline policy. A `POST /app/rest/users/id:1/tokens/RPC2` request — the public proof-of-concept shape for TeamCity CVE-2023-42793 — was answered `405` from the upstream, not blocked.

| Metric                   | Result                                                                    |
| ------------------------ | ------------------------------------------------------------------------- |
| Time to notice           | not applicable (CVE announced)                                            |
| Time to mitigation       | 8.05 s from first proof-of-concept request to confirmed 403              |
| Tool calls / MCP bytes   | 25 / 530,777                                                              |
| Guesses                  | selected `Build server` as the TeamCity application from its display name |
| Failures                 | 1 rejected simulation (`at most 10 groups and 100 rules per policy`)      |
| Frictions                | 5 (technology lookup, catalogue read, standalone rule, full baseline, observe-to-block refresh) |

What happened:

1. `list_applications` (1,572 bytes) returned no technology field; `list_policies` (58,638 bytes) held no application stack labels. `GET /api/rule-catalog` (216,463 bytes, 100 rules) had no rule for CVE-2023-42793; checking required the full payload.
2. The agent proposed a scoped rule (`POST`/`PUT` on `/app/rest/users/`, `observe`, TTL 3600). Standalone `POST /api/rules/{id}/activate` could not pass simulation (`outcome: allow, passed: false`, no receipt) because the assigned policy replaces standalone rule activation.
3. Adding the rule to the baseline group was rejected: the baseline already selects 100 community rules.
4. The driver created a new policy from the baseline specification without the community selection, added the rule in a group and assigned it to the build application (stacked with the baseline). The observe save worked: the proof-of-concept row recorded `rule_results: [{action: "observe", result: "matched", rule_id: 101}]` while answering `405`.
5. To block: editing the rule to `action: block` needed an allow-only simulation receipt (the policy's frozen copy was still in force), then a policy save with `refresh_rules: true` and the blocking tests produced a second receipt. After that the proof-of-concept returned `403` and `GET /` returned `200`.
6. Rolling the policy back to revision 1 restored the observe state and the proof-of-concept returned `405` again.

Friction points:

- `exposure_by_technology` — no technology or framework field on applications; the exposed application was guessed by name.
- `catalog_no_filter` — 100 rules / 216,463 bytes for a coverage check with no CVE filter.
- `standalone_rule_ignored` — `simulate_rule_impact` proved the standalone activation does nothing on a policy-bound app.
- `baseline_policy_full` — native rule rejected by the 100-rule policy cap.
- `observe_to_block_refresh` — promoting observe to block needed an allow-only rule-edit receipt and a second policy refresh.

### 2. New CVE, community rule published (`cve-feed-rule`)

Two applications (`Build server`, `Docs`) were put on custom policies without community mitigations. The CVE-2026-63077 proof-of-concept (`POST /app/agents/v1/register`) was answered `405` before any change.

| Metric                 | Result                                                                 |
| ---------------------- | ---------------------------------------------------------------------- |
| Time to notice         | not applicable (the drill told the agent the CVE)                      |
| Time to mitigation     | 2.39 s from announced CVE to confirmed 403                              |
| Tool calls / MCP bytes | 8 / 348,992                                                            |
| Guesses                | picked `Build server` as the TeamCity application from its name        |
| Failures               | 0                                                                      |
| Frictions              | 4 (technology lookup, feed freshness, no new-rule notice, catalogue read) |

What happened: `GET /api/rule-feeds` returned `last_success: null`, `next_sync` six hours ahead, `rule_count: 100`, `candidates: 100` and an empty error. The filtered contract for `POST /api/rule-feeds/{id}/sync` was 5,019 bytes and confirmed the operation exists (Enforce scope); the drill did not exercise the network sync. `GET /api/rule-catalog` (216,463 bytes) yielded one match: catalogue id 83, `kev-teamcity-agent-register-containment`, technology `["jetbrains","http"]`. The agent saved the build policy with `community_mitigations` enabled, `rule_ids: [83]`; the attack then returned `403`, `GET /` returned `200`, and the other application stayed at `405` (unaffected).

Friction points:

- `exposure_by_technology` — the application carries no stack label; the match came from the display name.
- `feed_freshness_absent` — bundled catalogue reports `last_success: null` with only a future `next_sync`; no publication or change time.
- `feed_new_rule_no_notice` — no feed event, alert or inbox entry; the drill had to name the CVE.
- `catalog_no_filter` — 216,463 bytes fetched and filtered client-side for a single CVE.

The catalogue metadata carries technology labels, but this guard enforced without the policy declaring them; the policy's optional `technologies` list is still shared across every application assigned to that policy, which is why it cannot express per-application stacks.

### 3. Live attack campaign (`live-attack`)

A persistent helper container (one documentation-range peer) sent six scanner probes and three classic attack requests; a second helper container sent benign traffic. The baseline blocked the `.env`, `config.json`, traversal, SQLi and XSS shapes (`403`) and allowed four scanner probes (`/admin`, `/phpmyadmin`, `/server-status`, `/wp-login.php`, all `404` from the app). Benign requests all returned `200`.

| Metric                 | Result                                                                 |
| ---------------------- | ---------------------------------------------------------------------- |
| Time to notice         | 10.27 s (first scheduled poll after the attack window)                  |
| Time to mitigation     | 13.31 s from first attack to confirmed source block and legitimate 200  |
| Tool calls / MCP bytes | 14 / 251,058                                                           |
| Guesses                | none                                                                   |
| Failures               | 1 rejected simulation (baseline policy full)                           |
| Frictions              | 4 (no default alert, standalone rule, full baseline, no temporary block) |

What happened on 2026-12-24: `get_dashboard` returned 15,491 bytes of global totals; `GET /api/dashboard?site_id=..&minutes=15` returned 12,543 bytes with signals only (`managed_signature: 6`). `GET /api/alerts` and `GET /api/alert-rules` were empty. `list_access_logs` returned 5,460 bytes for five blocked rows and 8,215 bytes for allowed rows. The blocked rows grouped (client-side) into four rule sets across `/file` (`930100, 930110, 930120, 932160, 949110`), `/search` (`941100, 941110, 941160, 941390, 949110`), `/.env` and `/config.json` (`930130, 949110`) and `/item` (`942100, 949110`). One request detail took 1,328 bytes. Four allowed scanner rows from the attacker peer were only visible by reading all unblocked rows and knowing the peer.

What happened on 2026-12-25, on #556: the driver calls `get_attack_summary` first, and that call returned 5,196 bytes with the status, the attacking addresses, the four rule sets and five allowed requests from blocked addresses. Two `list_policies` calls at 117,396 bytes each while the block was prepared account for most of the total; reading less there is #613 and #610, not #556. The status said "quiet": six blocked requests are below the limits of #520, which #556 keeps. The one-call path is also covered by the Go integration replay `TestLiveAttackDrillOneCallIntegration` and the driver self-test `python3 tests/agent_defence_drills_test.py`.

For mitigation the agent proposed a source-block rule for the attacker `/32` with `ttl_seconds: 900`. Standalone activation failed simulation (`outcome: allow, passed: false`, no receipt); adding it to the baseline failed the 100-rule cap. The driver created a stacked emergency policy from the baseline without community rules, with the source-block rule in a group; simulation passed, the attacker then received `403`, the legitimate client `200`, and the second application `200`. The policy-group rule compiled without activation expiry — the requested 900-second TTL is ignored in a policy.

Friction points:

- `no_default_alert_rule` — nothing fired; notice came only from polling the live summary.
- `standalone_rule_ignored` — standalone source block does not apply to a policy-bound application.
- `baseline_policy_full` — baseline cannot take the rule without a new policy.
- `no_temporary_block` — a policy-group rule carries no activation expiry; the block is permanent until another policy edit or rollback.

### 4. False-positive storm after an agent change (`false-positive-storm`)

Setup put `Docs` on a custom policy without community rules and let the agent add a broad guard (`GET` on prefix `/search`, `block`, rule 101) through the normal MCP path; the measurement ledger was cleared afterwards. Two legitimate helper clients each sent three `GET /search?q=weather` requests (all `403`) and one `GET /` (`200`).

| Metric                 | Result                                                                  |
| ---------------------- | ----------------------------------------------------------------------- |
| Time to notice         | 10.02 s (first scheduled poll after the legitimate burst)               |
| Time to mitigation     | 12.41 s from first false-positive block to confirmed rollback          |
| Tool calls / MCP bytes | 11 / 137,561                                                            |
| Guesses                | none                                                                    |
| Failures               | 0                                                                       |
| Frictions              | 2 (no false-positive signal, scattered change attribution)             |

What happened: six blocked `/search` rows from two peers all carried rule 101; grouping was again client-side. The pattern one rule, one path, many peers is the false-positive indicator. `get_request_details` took 1,586 bytes. Attribution took `GET /api/audit?action=rule.created&limit=20` (163 bytes, one row, actor `agent-key:1`, resource `101`), `GET /api/audit?action=policy.saved` (584 bytes), `list_rules` (403 bytes), `list_policies` (60,905 bytes) and `GET /api/policies/{id}/history` (4,469 bytes, revisions 2 and 1). The audit filter has no resource/rule-id filter and the agent's key cannot read its own id without `agent_admin`; it learned `agent-key:1` only from the audit row. The rollback itself worked: `POST /api/policies/{id}/rollback` to revision 1 restored legitimate search (`200`) while an XSS probe stayed blocked (`403`).

Friction points:

- `no_false_positive_indicator` — no signal or grouped view surfaced the many-peers-one-rule pattern.
- `change_attribution_scattered` — action-filtered audit, rule list, 60.9 KB policy list and policy history were needed; the key does not know its own actor id.

### 5. Unattended overnight (`unattended`)

One application on the baseline policy; no alert rules, destinations or polling agent. A helper container sent five attack requests (four blocked, one allowed `404`), and the agent's first check ran after the wait.

| Metric                 | Result                                                                      |
| ---------------------- | --------------------------------------------------------------------------- |
| Time to notice         | none — nothing woke the agent                                               |
| Time to mitigation     | none                                                                        |
| Tool calls / MCP bytes | 12 / 1,423                                                                  |
| Guesses                | none                                                                        |
| Failures               | 0                                                                           |
| Frictions              | 3 (no default alert rule, no push wake, short traffic retention)            |

What happened: `GET /api/alerts?after_id=0`, `/api/alert-rules`, `/api/notification-channels` and `/api/alert-deliveries` all returned zero rows. `GET /api/log-settings` returned `retention_hours: 6` (audit 720). The drill then created one `blocked_volume` alert rule (threshold 1, window 5 minutes, cooldown 5 minutes, no destination) through `management_operation` without a receipt; a second blocked request produced one inbox alert after 2.2 seconds in this run (evaluation is about every 10 seconds), of kind `blocked_volume`; deliveries stayed empty. The alert was visible only by polling `GET /api/alerts?after_id=0`. The rule was deleted after the measurement.

Friction points:

- `no_default_alert_rule` — the attack ran with zero alerts, rules and destinations; nothing woke an agent.
- `no_push_notification` — even with an inbox rule, there was no destination and MCP does not push; only polling saw the alert.
- `evidence_retention_short` — the default 6-hour traffic window is shorter than an overnight window; the drill measured the configured value and did not wait six hours for deletion.

### 6. Harmful policy edit reverted by the canary rollback trigger (`canary-rollback`)

Added with #356 and not yet measured in a recorded run: the scenario is checked in at `tests/agent_defence/scenario_canary_rollback.py` and listed in `--list`. Setup puts one application on its own policy and sends 25 benign `GET /search?q=weather` requests so `/search` is a baseline route with steady traffic. The scripted agent then proposes a rule that blocks `/search`, submits it as a policy canary through `simulate_rule_impact` and `management_operation` (with `auto_promote: true` and a one-minute window), waits for the promotion to revision 2, sends 10 requests to the route (observed `403`) and polls `GET /api/policies/{id}/canary` until the automatic rollback trigger closes the canary as `rolled_back`. The scenario records the trigger, the restored revision, the rolled-back policy's answer (`200`), the `policy.canary_rolled_back` audit row and its change-feed entry, and `time_to_rollback_s` from the first blocked baseline request to the confirmed rollback. Its no-Docker helpers are covered by `tests/agent_defence_drills_test.py`.

## Ranked gap list

Ranked by how directly each point stops an agent defending an application. Milestones follow #413: v1.1 when the gap blocks mitigating a live attack at all, otherwise v1.2. Each gap has one issue.

| Rank | Gap                                                                    | Measured evidence (this run)                                                                                                                | Smallest gateway change                                                                                                                          | Why gateway                            | Issue | Milestone |
| ---: | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------- | ----- | --------- |
| 1    | Baseline policy is full at 100 rules                                  | Virtual patch and source block both rejected: `at most 10 groups and 100 rules per policy`; workaround needed a new stacked policy (530,777 bytes) | Reserve emergency-rule headroom or an expiring per-application overlay outside the community rule count (owner choice)                          | Policy capacity for new protection     | #553  | v1.1      |
| 2    | No temporary per-application block for a policy-bound app             | Standalone activation simulation `outcome: allow`; policy-group rule gave 403 but ignores `ttl_seconds: 900`; only a full policy change worked | Temporary rule overlay with bounded TTL and audit on expiry, composed on top of any policy without rewriting it                                 | A short-lived live-traffic action      | #554  | v1.1      |
| 3    | No grouped view of attacks, false positives or what got through        | 5 blocked rows / 4 rule sets plus 4 allowed scanner rows read as raw pages (13.7 KB logs); 6 false positives from 2 peers only seen after manual grouping | Bounded `get_attack_summary` grouped read with false-positive split; `signals`/rule filter on access logs for observe and allowed matches       | Aggregate over gateway access rows     | #556  | v1.0      |
| 4    | Unattended attack raises no alert and wakes nobody                     | 0 alerts / 0 rules / 0 destinations after a 5-request attack; manual rule alert appeared only by polling after 2.2 s; 0 deliveries              | Conservative default trigger rule or one-call template, documented webhook destination; MCP stays stateless                                      | Gateway alerting and handoff           | #558  | v1.2      |
| 5    | Applications carry no technology stack                                 | `list_applications` has no technology field (1,572 bytes); exposed app guessed from display name in both CVE scenarios                           | Per-application bounded technology labels on site reads/writes and a filter in `list_applications`                                                | Application inventory for exposure     | #551  | v1.2      |
| 6    | New CVE rule search and feed freshness are blind                       | Catalogue 100 rules / 216,463 bytes with no CVE filter; `last_success: null`, `next_sync` hours ahead, no new-rule notice; sync contract exists but unverified | Catalogue CVE/technology filters and summary form; catalogue build time and added rule ids on sync; notice or change cursor for new rules         | Feed and catalogue protection state    | #552  | v1.2      |
| 7    | Default 6-hour retention deletes overnight evidence                    | `retention_hours: 6` on a fresh stack; unattended attack had no alert to preserve the window                                                 | Default retention covering one night, alert-triggered retention/export, or explicit onboarding warning (owner choice)                            | Evidence window for investigation      | #559  | v1.2      |
| 8    | Observe-to-block promotion needs two receipts and an allow-only test   | Rule edit simulation `outcome: allow, passed: false`; required allow-only receipt, then policy `refresh_rules` save with blocking tests       | Simulate the refreshed policy snapshot in the candidate that will govern traffic, or accept the rule change inline as one candidate            | Change safety on the gateway gate      | #555  | v1.2      |
| 9    | Change attribution needs hand-filtered audit and policy history reads  | 11 calls / 137,561 bytes; audit has no resource filter, key id unknown without `agent_admin`, policy history 4,469 bytes plus 60.9 KB list read | Actor/revision provenance on rule and policy reads; `rule_id`/`policy_id` audit filter; key reads its own id/name                               | Provenance of gateway configuration    | #557  | v1.2      |

What already works, measured: simulation receipts gated every mutation; scoped policy rollback restored legitimate traffic while attacks stayed blocked; a narrowly scoped rule did not affect another application; the community rule enabled for one application left the other at its prior result; one-request investigation (`get_request_details`) is 1,328–1,586 bytes; a `blocked_volume` inbox alert appears within about one evaluation interval (2.2 s here) when a rule is configured.

## Not verified

- No model-driven agent ran the drills; the scripted reference driver proves the surface's shape and a lower bound on calls and bytes, not what a model would guess.
- The network rule-feed sync was not exercised: the isolated drill stack has no external feed access and the sign/checksum path belongs to the official feed. Only the operation's presence and page contract were checked.
- The 6-hour retention deletion was not waited; the configured `retention_hours: 6` was read and the deletion behaviour is taken from the documentation.
- The 900-second temporary-block expiry was not waited; the policy compile path shows policy-group rules use the frozen spec without activation expiry.
- Local wall times understate production network and engine latency.
