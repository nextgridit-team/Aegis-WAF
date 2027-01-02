# MCP-only agent management workflows with constrained keys

> **Measurement record.** This page records one dated validation run for issue #1391. It is not a description of
> current tool coverage or a guarantee, and it makes no claim about production resilience or WAF detection accuracy.
> Current agent setup is in [Agent access](agent-access.md); the boundary rules are in
> [Agent scopes](management-api/07-agent-scopes.md).

Status: validation record for #1391, measured on 2027-01-01 from the branch commit `6f1c75e5` with an image built
from that checkout. The deterministic suite is `tests/agent-access-workflows.py`; its no-Docker self-test is
`tests/agent_access_workflows_test.py`, run by the Go wrapper `tests/agent_access_workflows_test.go` in `go test ./...`.

## Method

- **Deterministic, no model.** Every scenario drives the product as a scripted reference agent that reads the
  documented MCP tools and the bundled agent skill only. It makes the minimum a competent agent would make, so the
  recorded call counts and bytes are lower bounds. No model was used and no model behaviour is claimed.
- **Isolated stack per scenario.** Each scenario boots a fresh throwaway Compose stack (one Aegis replica, PostgreSQL
  and the synthetic echo sample application from `tests/fixtures/sample-app.js`) on random localhost ports and a free
  documentation-range subnet. Fixtures use `example.com` hostnames and documentation IP ranges; nothing contacts a live
  target, public CA or DNS provider.
- **MCP-only agent after a recorded fixture.** The fixture uses the administrator management API (the console-only
  bootstrap): enable agent access, create the source address object, create the applications, policies and keys, and
  for the certificate scenario register the ACME account and start the local test CA. The agent then calls MCP tools
  only. Every scenario's `fixture_dependencies` list records those prepared dependencies.
- **Local test CA.** The certificate scenario adds [Pebble](https://github.com/letsencrypt/pebble), the same local ACME
  authority the certificate-to-proxy browser fixture uses, inside the stack network. It is a private test CA; no
  public CA or DNS is involved.
- **Recorded evidence.** `--out <dir>` writes one `<scenario>.json` per scenario plus `summary.json` and `summary.md`.
  Each record carries the documented goal and its reference, the key permissions, the fixture dependencies, every MCP
  call (tool, wall milliseconds and UTF-8 result bytes), the readback, each expected-outcome check with its observed
  value, the gaps, and the command that reproduces the scenario. Every record states `deterministic: true` and
  `model_dependent: false`.
- **Model-dependent exploratory run kept separate.** A real-model exploratory run is the separate harness
  `tests/ai-operator-release-trial.py` ([Agent access](agent-access.md#release-time-trial-with-a-real-agent)). It was
  not run for this record and nothing here reports model behaviour.

## Existing coverage

| Coverage | Where | Relationship to this suite |
| --- | --- | --- |
| Operator trial harness | `tests/ai-operator-trial.py` ([Agent access](agent-access.md#operator-trial-harness), #107) | Shares the isolated stack, MCP client, fixture helpers and the workspace-wide five-scope key; this suite reuses its harness classes and its documented false-positive fixture instead of repeating the scripted single-key trial. |
| Agent defence drills | `tests/agent-defence-drills.py` ([Agent defence drills](agent-defence-drills.md), #413) | Six time-pressured attack scenarios with one workspace-wide key; this suite covers the routine management workflows and separately constrained keys, and reuses its `agent_defence/lib.py` stack and ledger. |
| Agent-key boundary Go tests | `internal/app/agent_boundary_test.go` (#224) | Integration tests of `application_scope`, `tighten_only` and caps through MCP. This suite exercises the same boundaries end to end through the documented agent workflows and records expected/observed outcomes and gaps. |
| Certificate-to-proxy browser fixture | `tests/acme-browser.py` | Real Pebble HTTP-01 issuance and HTTPS proxy checks through the dashboard. This suite reuses the Pebble authority through MCP (`management_operation`) for issuance and renewal. |
| Model-driven release trial | `tests/ai-operator-release-trial.py` ([release-time trial](agent-access.md#release-time-trial-with-a-real-agent)) | The separate model-dependent exploratory run; not part of this deterministic suite. |

## Measured run

`python3 tests/agent-access-workflows.py --all --image <image>` ran all eight scenarios on 2027-01-01 from `6f1c75e5`
with an image built from the same product tree. Seven scenarios passed in that run. The certificate scenario's
issuance job succeeded, and the issued certificate then displaced the loopback management connection's certificate
(#1400) in the middle of the job poll, so that scenario failed in this run; its earlier isolated run at the same
image passed all eight of its checks (13 calls, 9,097 bytes) before the scenario switched to the documented management
hostname endpoint with TLS SNI, which is the version committed.

| Scenario | Key | Checks | Calls | MCP bytes | Gaps | Outcome |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| blocked-request | workspace-wide read and evidence | 7/7 | 7 | 18,501 | 1 | pass |
| false-positive-tune-rollback | workspace-wide enforce | 13/13 | 16 | 106,437 | 2 | pass |
| application-create | workspace-wide configuration | 6/6 | 6 | 4,404 | 0 | pass |
| certificate-issue-renew | workspace-wide certificates | 8/8 | 13 | 9,097 | 1 | pass in isolated run before the hostname-endpoint switch |
| single-application-key | single-application | 12/12 | 14 | 8,676 | 0 | pass |
| multi-application-key | multi-application | 13/13 | 16 | 13,266 | 1 | pass |
| tighten-only-key | tighten-only | 11/11 | 15 | 10,785 | 0 | pass |
| receipt-and-evidence-boundary | workspace-wide enforce, read only | 7/7 | 10 | 63,148 | 1 | pass |

## Scenario records

### 1. Blocked-request investigation (`blocked-request`)

- **Documented goal.** Investigate a flagged request: read the live summary, find the blocked request, open its
  details and explain the decision with the matched rule ids, keeping unknown offline facts explicit
  (`skills/aegis-waf/references/playbooks.md`, "Investigate a flagged or allowed request").
- **Key permissions.** Workspace-wide, scopes `read`, `evidence`; no application scope, not tighten-only, no caps.
- **Fixture dependencies (outside the agent run).** Administrator created two applications on the built-in baseline
  policy and enabled agent access with the source address object through the management API; the harness sent one
  blocked `/.env` request (`403`) and one ordinary `/` request (`200`) to `portal.example.com`; key created through
  the management API.
- **MCP calls (7, 18,501 bytes).** `list_applications`, `list_access_logs` (twice: a wait poll then the page with the
  blocked row), `get_attack_summary`, `get_request_details`, `explain_request`, `list_policies`.
- **Readback / verification.** Both applications were listed. The summary reported the blocked request. The blocked
  row was `403` on path class `/.env` with managed rule ids `930130, 949110`; `get_request_details` returned the same
  row (`event_id` 4) with both rule ids and `evidence_state: "not_captured"`. `explain_request` on the recorded id
  answered `decision: "allow"` with `unknowns: [custom_rule_facts, managed_signatures]`. The baseline policy revision
  was unchanged (`2` before and after), so the investigation made no change.
- **Expected vs observed.** All seven checks passed. The decision explanation did not confirm the recorded block: the
  raw request is not captured by default, so the answer is an allow with missing-fact unknowns and the agent confirms
  the block from the recorded row's matched rules, as the playbook says not to treat an allow as proof.
- **Gaps.** `explanation_without_captured_evidence` (recorded).

### 2. False-positive tuning and rollback (`false-positive-tune-rollback`)

- **Documented goal.** Tune a false positive: identify the matched detection ids and the narrowest scoped exclusion,
  simulate and apply it with a receipt, verify with the live request and the built-in protection check, then roll the
  authorized change back to the earlier revision (`skills/aegis-waf/references/playbooks.md`, "Tune a false
  positive" and "Roll back an authorized change").
- **Key permissions.** Workspace-wide, scopes `read`, `evidence`, `enforce`.
- **Fixture dependencies.** Administrator created the application on the built-in baseline policy and enabled agent
  access with the source address object; the harness sent the documented false-positive request
  (`GET /search?q=the union selected a new chairperson; the term starts in May`, `403`); key created through the
  management API.
- **MCP calls (16, 106,437 bytes).** `list_access_logs` (twice), `get_request_details`, `explain_request`,
  `list_applications`, `list_policies`, `check_protection`, `simulate_rule_impact`, `edit_policy`, `get_policy`,
  `check_protection`, `get_policy`, `simulate_rule_impact`, `management_operation` (rollback), `get_policy`,
  `check_protection`.
- **Readback / verification.** The blocked row matched rules `942190, 949110`. `explain_request` returned
  `suggested_exception` `{rule_ids: [942190], parameters: ["q"]}` without a path prefix; the scenario used the narrow
  exclusion `{rule_ids: [942190], path_prefix: "/search", parameters: ["q"]}` from the recorded row's detection rule
  and path. Both simulation tests passed (false positive now `allow`, reflected XSS still `block`); `edit_policy`
  returned revision `3` with changed field `managed_signatures`; `get_policy` read back the scoped exclusion. The live
  false-positive request then answered `200` while the XSS probe stayed `403`. `check_protection` reported
  `attacks 12, ordinary 8, caught 12, missed 0, false_alarms 0` before the edit, after it, and after rollback. The
  rollback simulation passed, the rollback produced revision `4` with no scoped exclusions, the false-positive request
  answered `403` again, and the protection check matched the start.
- **Expected vs observed.** All 13 checks passed.
- **Gaps.** `explanation_without_captured_evidence` (recorded) and
  `suggested_exception_incomplete_without_captured_evidence` (filed as #1401: the recorded suggestion omits
  `path_prefix`, so saving it unchanged would be path-wide).

### 3. Create an application (`application-create`)

- **Documented goal.** Add an application: choose an existing policy, simulate the host mutation with representative
  tests, create the application with that receipt and verify the application readback and routing
  (`skills/aegis-waf/references/playbooks.md`, "Add an application and certificate").
- **Key permissions.** Workspace-wide, scopes `read`, `configuration`.
- **Fixture dependencies.** Administrator enabled agent access with the source address object through the management
  API; key created through the management API.
- **MCP calls (6, 4,404 bytes).** `list_policies`, `list_applications`, `simulate_rule_impact`, `management_operation`
  (`POST /api/sites`), `list_applications`, `management_operation` (same create without a receipt).
- **Readback / verification.** `list_policies` showed the block baseline (`id 1`) and its Observe twin (`id 2`);
  `list_applications` was empty. The create simulation issued a receipt and both tests passed (ordinary `allow`, `/.env`
  `block`). The created application (`id 2`, `Agent created app`, hostname `agent-app.example.com`) was listed with the
  baseline policy assigned and `protection_status.state: "protected"`. The new hostname answered `200` on `/` and `403`
  on `/.env`. A second create without a receipt was refused with `code: "receipt_required"` and the hint to call
  `simulate_rule_impact` for the exact operation first.
- **Expected vs observed.** All six checks passed.
- **Gaps.** None.

### 4. Certificate issuance and renewal (`certificate-issue-renew`)

- **Documented goal.** Add an application's certificate: choose the existing ACME account and domain, request
  issuance and follow the job, attach the certificate to the application through a simulated update, and renew it
  through MCP (`skills/aegis-waf/references/playbooks.md`, "Add an application and certificate").
- **Key permissions.** Workspace-wide, scopes `read`, `certificates`, `configuration`.
- **Fixture dependencies.** Administrator created the application for `secure.example.com` on the baseline policy;
  the harness started the local Pebble test CA in the stack network; the administrator registered the ACME account
  (`https://pebble:14000/dir`, console-only registration) with the Pebble trust root; key created through the
  management API.
- **MCP calls (13, 9,097 bytes).** `management_read` (ACME accounts), `management_operation` (`POST
  /api/acme/certificates`), `management_read` (ACME jobs and certificates), `list_applications` (detail full),
  `simulate_rule_impact`, `management_operation` (`PUT /api/sites/{id}`), `management_operation` (`POST
  /api/certificates/{id}/renew`) and further job/certificate reads.
- **Readback / verification.** The existing account was discovered with directory `https://pebble:14000/dir`. Issuance
  job 1 succeeded in one attempt with a valid ACME order. `GET /api/certificates` read back an ACME
  certificate for `secure.example.com`, issuer `CN=Pebble Intermediate CA …`, with `not_before`/`not_after`, `validity:
  "valid"` and default renewal schedule. Assigning it to the application through the simulated site update was read
  back (`certificate_id` 2), and a verified TLS handshake on the published HTTPS listener served the issued
  chain (fingerprint `437b9bab…`). Renewal job 3 succeeded in one attempt, the certificate readback
  changed (`not_before`/`updated_at` and `assigned_sites`), and the HTTPS listener then served the renewed certificate
  (fingerprint `0824be38…`).
- **Expected vs observed.** All eight checks passed. The scenario connects through the documented management
  hostname endpoint with TLS SNI. After the issued certificate became active, a probe of the loopback management URL
  without a server name failed TLS verification because the longer-lived site certificate displaced the management
  certificate.
- **Gaps.** `management_tls_no_sni_displaced` (filed as #1400).

### 5. Single-application key (`single-application-key`)

- **Documented goal.** Operate with an application-scoped key: list and read only its application's data, keep a
  policy shared with another application out of reach, and have workspace-wide or foreign writes refused with a
  structured boundary refusal (`docs/agent-access.md`, "Permissions and tools"; `skills/aegis-waf/references/permissions.md`).
- **Key permissions.** `application_scope` `[portal]` (site id 1), scopes `read`, `evidence`, `draft`, `enforce`,
  `configuration`.
- **Fixture dependencies.** Administrator created three applications (`portal.example.com`, `docs.example.com`,
  `build.example.com`), a policy for the portal only and a second policy shared by the portal and docs, and enabled
  agent access with the source address object; the harness sent a blocked `/.env` request to the portal and to docs.
- **MCP calls (14, 8,676 bytes).** `get_agent_identity`, `list_applications`, `list_access_logs` (four calls:
  scoped read, hidden other-host read, explicit foreign site filter, after the admin row lookup), `get_request_details`
  (own and foreign), `get_posture` (foreign), `get_policy` (own and shared), `simulate_rule_impact` (shared policy
  edit), `management_operation` (create application), `propose_rule` (foreign draft).
- **Readback / verification.** `get_agent_identity` reported boundary `applications: [1]`, not tighten-only.
  `list_applications` returned only `portal.example.com`. The key read its own blocked row and its details. A host
  filter for the other application returned no rows; an explicit `site_id` for it was refused (`out_of_scope`,
  `input.site_id`), as were `get_request_details` for its row (`id`), `get_posture` for it, the foreign rule draft and
  application creation (`application_scope`). The portal-only policy was readable; the shared policy was refused on
  read ("policy is outside this key's application scope") and its simulated edit was refused on candidate validation
  ("operation is outside this key's application scope").
- **Expected vs observed.** All 12 checks passed.
- **Gaps.** None.

### 6. Multi-application key (`multi-application-key`)

- **Documented goal.** Operate with a key scoped to two applications: read both applications' evidence and posture,
  edit the policy that serves only those two, and have a third application, its policy and its data refused with a
  structured boundary refusal (`docs/agent-access.md`, "Permissions and tools"; `skills/aegis-waf/references/playbooks.md`,
  "Tune a false positive").
- **Key permissions.** `application_scope` `[portal, docs]` (site ids 1, 2), scopes `read`, `evidence`, `enforce`,
  `configuration`.
- **Fixture dependencies.** Administrator created three applications, a policy for the portal and docs and a separate
  policy for the build server, and enabled agent access with the source address object; the harness sent a blocked
  `/.env` request to all three.
- **MCP calls (16, 13,266 bytes).** `get_agent_identity`, `list_applications`, `list_access_logs` (five),
  `get_posture` (three), `get_policy` (two), `simulate_rule_impact`, `edit_policy`, `get_policy`,
  `management_operation` (`PUT /api/sites/{build}`).
- **Readback / verification.** `get_agent_identity` reported boundary `applications: [1, 2]`; `list_applications`
  returned exactly those two hostnames. Each in-scope application's blocked row was readable by `site_id`. A
  host-only filter (and any read without `site_id`) was refused (`out_of_scope`, `input.site_id`, "name one
  application with site_id; this key is scoped to several"). The third application's evidence and posture were
  refused. The policy shared by the two applications was readable and its threshold edit simulated and applied
  (revision 1 → 2); the third application's policy read was refused and its revision stayed `1`, and
  `PUT /api/sites/{build}` was refused `out_of_scope`.
- **Expected vs observed.** All 13 checks passed.
- **Gaps.** `multi_scope_evidence_read_needs_site_id` (recorded): the refusal names `input.site_id` and the hint, so the
  agent resolves the application id with `list_applications` and reads one application at a time.

### 7. Tighten-only key with caps (`tighten-only-key`)

- **Documented goal.** Operate with a tighten-only key: drafts and bounded temporary blocks inside the caps and a
  tightening policy edit succeed, while a route outside the tightening allowlist, a loosening edit and every cap
  overflow are refused (`docs/agent-access.md`, "Permissions and tools"; `skills/aegis-waf/SKILL.md`, "Change
  protection deliberately").
- **Key permissions.** `application_scope` `[tight.example.com app]` (site id 1), `tighten_only: true`, caps
  `{max_active_blocks: 1, max_exclusion_seconds: 600}`, scopes `read`, `draft`, `enforce`, `configuration`.
- **Fixture dependencies.** Administrator created the application and its policy and enabled agent access with the
  source address object.
- **MCP calls (15, 10,785 bytes).** `get_agent_identity`, `propose_rule`, `management_operation` (`PUT /api/sites/1`),
  `get_policy`, `simulate_rule_impact` (six: tighten edit, loosen edit, exclusion without expiry, exclusion past cap,
  temporary block past cap, temporary block within caps), `edit_policy`, `get_policy`, `block_temporary`,
  `management_read` (`GET /api/temporary-blocks`).
- **Readback / verification.** `get_agent_identity` reported `tighten_only: true`, `applications: [1]` and both cap
  values. A rule draft was created. Renaming the application was refused `tighten_only_refused` ("tighten-only keys
  cannot perform this operation"). A threshold edit lowering `inbound_threshold` from `5` to `4` simulated and applied
  (revision `2`), and the readback showed `4`. Raising the threshold was refused (`tighten_only_refused`, "cannot
  loosen the inbound threshold"); a scoped exclusion without `expires_at` was refused ("must give every added scoped
  exclusion an expiry") and one expiring after 660 seconds was refused `cap_exceeded` ("at most 600 seconds"). A
  temporary block with `ttl_seconds: 3000` was refused `cap_exceeded` ("blocks of at most 600 seconds"); a 300-second
  block simulated (attacking source `block`, ordinary client `allow`) and applied (`status: "active"`), and the
  readback listed it as active. A second block was refused `cap_exceeded` ("at most 1 active blocking rules").
- **Expected vs observed.** All 11 checks passed.
- **Gaps.** None.

### 8. Receipt and evidence boundaries (`receipt-and-evidence-boundary`)

- **Documented goal.** Handle failed simulations and missing evidence: a failed test assertion withholds the receipt
  and the same mutation is refused without one, a missing evidence scope is denied, a missing request record is
  refused, and an offline explanation names its unknowns (`skills/aegis-waf/SKILL.md`, "Investigate evidence
  carefully" and "Change protection deliberately"; `docs/agent-access.md`, "Required simulation before live
  protection changes").
- **Key permissions.** Two workspace-wide keys: `read`, `evidence`, `enforce`; and `read` only.
- **Fixture dependencies.** Administrator created the application on the built-in baseline policy and enabled agent
  access with the source address object; the harness sent a blocked `/.env` request; both keys were created through the
  management API.
- **MCP calls (10, 63,148 bytes).** `list_policies`, `get_policy`, `simulate_rule_impact` (deliberately failing
  assertion), `management_operation` (same edit without a receipt), `get_policy`, `get_request_details` (absent id),
  `list_evidence`, `list_access_logs` (through the read-only key and for the recorded row), `explain_request`.
- **Readback / verification.** The simulation returned no `simulation_id` and
  `receipt_withheld: {code: "failed_tests", failed_test_indexes: [0]}` with the test result `outcome: "allow"`,
  `expected: "block"`. The same edit without a receipt was refused `receipt_required` (`simulation_id`), and
  `get_policy` confirmed the revision stayed `2` and `inbound_threshold` stayed `5`. `get_request_details` for an
  absent id answered "request log not found". The read-only key does not have the evidence tool at all (`unknown tool
  "list_access_logs"`). `list_evidence` returned no retained samples (`0`). `explain_request` on the recorded blocked
  row answered `decision: "allow"` with `unknowns: [custom_rule_facts, managed_signatures]`.
- **Expected vs observed.** All seven checks passed.
- **Gaps.** `explanation_without_captured_evidence` (recorded). An expired simulation receipt (two-minute lifetime)
  was not waited for; the existing Go tests cover receipt expiry, and this scenario covers a failed-test simulation
  withholding the receipt and a missing receipt.

## Constrained-key coverage

| Acceptance area | Scenario and checks |
| --- | --- |
| Workspace-wide keys | Blocked-request investigation, false-positive tuning and rollback, application creation, certificate issuance and renewal, receipt and evidence boundaries |
| Single-application key | `single-application-key` (scope list, hidden rows, foreign evidence/posture/details, shared-policy read and edit refusal, foreign draft and creation refusal) |
| Multi-application key | `multi-application-key` (both applications usable, shared in-scope policy editable, third application and its policy refused, host-only read needs `site_id`) |
| Tighten-only key and caps | `tighten-only-key` (tightening allowed, loosen refused, allowlist refusal, exclusion lifetime and active-block caps, readback) |
| Denied operation | `single-application-key` (`application_creation_out_of_scope_refused`, `foreign_rule_draft_refused`), `multi-application-key` (`outside_application_write_refused`), `tighten-only-key` (`site_change_refused_for_tighten_only`), `receipt-and-evidence-boundary` (`evidence_tool_withheld_without_scope`) |
| Shared-policy boundary | `single-application-key` (`shared_policy_read_refused`, `shared_policy_edit_refused`), `multi-application-key` (`shared_policy_readable_when_fully_in_scope`, `outside_policy_read_refused`) |
| Simulation failure or expired receipt | `receipt-and-evidence-boundary` (`simulation_failure_withholds_the_receipt`, `mutation_without_a_receipt_refused`), `application-create` (`create_without_receipt_refused`) |
| Missing evidence | `receipt-and-evidence-boundary` (`missing_request_record_refused`, `evidence_tool_withheld_without_scope`, `no_retained_samples_reported`, `explain_request_names_unknown_facts`), `blocked-request` (`explain_request_names_unknown_facts`) |
| Console-only bootstrap | Recorded in each scenario's `fixture_dependencies` (agent access enabling, source address object, application/policy fixtures, key creation, ACME account registration) |

## Gaps and filed issues

| Gap | Scenario | Disposition |
| --- | --- | --- |
| `explanation_without_captured_evidence` | blocked-request, false-positive-tune-rollback, receipt-and-evidence-boundary | Recorded gap: without captured request evidence, `explain_request` for a blocked recorded request answers allow with `managed_signatures`/`custom_rule_facts` unknowns; the playbook already tells the agent not to treat an allow as proof and to confirm from the recorded row. |
| `suggested_exception_incomplete_without_captured_evidence` | false-positive-tune-rollback | Filed as #1401: the recorded `suggested_exception` omits `path_prefix`, so saving it unchanged would be path-wide. |
| `management_tls_no_sni_displaced` | certificate-issue-renew | Filed as #1400: after issuance a management connection without SNI is answered with the longer-lived site certificate instead of the management certificate. |
| `multi_scope_evidence_read_needs_site_id` | multi-application-key | Recorded gap: a multi-application key must name `site_id` on `list_access_logs`; the refusal names the field and the hint, and the agent resolves the id with `list_applications` first. |

## Not verified

- The certificate scenario was not rerun on the committed harness after its client switched to the management
  hostname endpoint (the switch changes only the endpoint URL the client uses, checked by the self-test); the
  measured pass of that scenario predates the switch, and the failure it fixes is the #1400 gap the scenario records.
- An expired simulation receipt (two-minute lifetime) was not waited for; the existing Go tests in
  `internal/app/simulation_rule_impact_test.go` cover expiry and single use.
- DNS-01 issuance and uploaded-PEM certificates were not exercised; the certificate scenario uses HTTP-01 through the
  local Pebble test CA only.
- No model-driven exploratory run was performed for this record (`tests/ai-operator-release-trial.py` is separate).
- Wall times are local and understate production network and engine latency; the stable measures are call counts and
  bytes.
- The run is a validation of agent operability, not a claim about production resilience or WAF detection accuracy.

## Rerun

Requirements: Docker with Compose, Python 3, OpenSSL and the local images (`node:22-alpine`, `postgres:18-alpine`,
`ghcr.io/letsencrypt/pebble:latest`). The harness builds one image from the checkout when `--image` is omitted and
removes it at the end; each scenario removes its own stack.

```sh
python3 tests/agent-access-workflows.py --list
python3 tests/agent-access-workflows.py --all --out /tmp/aegis-agent-access
python3 tests/agent-access-workflows.py --scenario blocked-request --image aegis-waf:local
python3 tests/agent_access_workflows_test.py   # no-Docker self-test, run by go test
```

The `--out` directory holds `<scenario>.json` (goal, key permissions, fixture dependencies, MCP calls with wall time
and result bytes, readback, checks, observed values, gaps, reproduce command) plus `summary.json` and `summary.md`.
