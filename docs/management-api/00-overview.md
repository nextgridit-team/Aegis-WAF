# Management API

All endpoint paths below are relative to `/api` on the management listener.
Stored private keys and bearer credentials are never returned by normal read APIs.
Use the dashboard for interactive management, or a cookie jar for automation:

- `GET /setup`, `POST /setup` (`username`, `password`, `secret`): one-time administrator bootstrap.
- `POST /login` (`username`, `password`): returns username and CSRF token and sets the session cookie.
  `GET /me` returns the current CSRF token.
  `POST /logout` revokes the session.
- `GET /status`: this replica's loaded version, database refresh health, propagation interval, access log drop count by cause (`queue_full`, `database_unavailable`, `crash_recovery`), and the number of access events generated.
  `dropped_access_logs` plus `dropped_access_logs_by_cause` and `access_events_generated` satisfy `generated = persisted + dropped` per replica.
  `storage` carries the database disk state: `database_bytes` (always reported), `volume` (`available` or `unavailable`), and when available `volume_total_bytes`, `volume_free_bytes` and `used_percent`; `state` is `ok`, `warning`, `critical` or `unavailable` against the tightest enabled `storage_pressure` thresholds (the defaults 80%/90% when no rule is enabled); `growth_bytes_per_hour` and `expected_full_hours` appear once enough shared samples exist, and `sampled_at` names the reading time.
  `connections` carries public connection admission: `open`, `limit`, `per_address_limit`, `refused`, `refused_by_reason` (`total`, `per_address`, `memory`), `memory_pressure`, and when a container memory limit is readable `memory_used_bytes` and `memory_limit_bytes`; management-listener connections are neither counted nor refused by this limit.
  Free space needs `DATABASE_VOLUME_PATH` pointing at a readable folder on the database volume; otherwise the volume is `unavailable`.
  If the storage read fails or exceeds its two-second budget, the endpoint still returns `200` with the rest of the payload: `storage` carries the worker's last snapshot, or `state: unavailable` with no snapshot yet.
  See [observability](../observability.md).
- `GET /sites`, `POST /sites`, `PUT /sites/{id}`, `DELETE /sites/{id}`: site management.
  Write fields: `name`, `hostnames`, `technologies`, `upstream`, nullable `certificate_id`, `redirect_https`, `preserve_host`, `enabled`.
  Send all fields on PUT.
  POST also accepts optional `initial_policy_id` for atomic default-policy assignment: omitted assigns the built-in Observe baseline, `0` creates the application without a policy, and a positive policy id assigns that policy; assignment failure rolls back the create.
  PUT rejects that create-only field when nonzero and never reassigns existing applications.
  `technologies` is an optional list of 1–64 byte stack labels (at most 16, no duplicates) naming what the application runs; reads return `[]` for an unlabelled application, a PUT that omits it keeps the stored labels, and an explicit empty list clears them.
  `GET /sites?technology=<label>` selects applications carrying that label on the full and summary lists.
  `GET /sites` and `GET /sites?include_totals=1` preserve existing fields and add each application's `protection_status` (`state`, `reason`, per-scope addresses/level/policies and `websocket` `{mode, messages_checked}`; the top-level `websocket` object reports the effective WebSocket mode `off`, `observe` or `block`, or `mixed` when client scopes differ, and whether client text messages are inspected); the `include_totals=1` response also returns `protection_totals` over the applications it returns, so `technology` narrows the totals with the list.
  `protection_status` also carries `untrusted_proxy` (`reason`, `hint`, `window_minutes`, `requests`, `source_addresses`, `client_header_requests` — counts only, never the addresses) when the newest traffic sample shows more than half of its requests carrying a client address header that was not read as the visitor identity, from at most five source addresses.
  `GET /sites?summary=true` returns the compact rows `{id, name, hostnames, technologies, enabled, policies, protection_status}` without settings, header or certificate objects; MCP `list_applications` returns this summary by default, accepts `technology` to select applications by label, and `{"detail":"full"}` returns the complete configuration list.
  Policy reads include `built_in_key` so the Observe baseline can be identified.
  Reads also carry read-only restore state: `recovery_pending` and `recovery_dependencies` (see [Restored applications in recovery](23-restored-applications.md)).
  PUT refuses `enabled:true` with 409 while recovery is pending and refuses client-supplied recovery fields with 400.
- `GET /sites/{id}/api-contract`: the application's current imported API contract — import id, endpoint count, actor and timestamp.
  `GET /sites/{id}/api-contract/endpoints`: the current contract's endpoint inventory (method, path template, parameters with name/location/required, request content types) plus observed undeclared endpoints, ordered by path then method.
  Each entry carries `declared`, `request_count`, `first_seen` and `last_seen`; statistics survive contract re-imports and at most 256 undeclared endpoints are retained per application.
  `GET /sites/{id}/api-contract/summary`, `GET /sites/{id}/api-contract/violations` and `GET /sites/{id}/api-contract/undeclared` are compact agent reads for the inventory totals, top violations by endpoint and retained undeclared endpoints.
  `POST /sites/{id}/api-contract` (`document`): import an OpenAPI 3.0/3.1 document as JSON or YAML text; the parse is strict and bounded — no external reference fetching, no code execution, hard caps on paths, endpoints, parameters and content types — and a malformed document is rejected with 400 before anything is stored.
  YAML anchors and aliases are refused with 400: storing shared values would expand them, so reuse belongs to `$ref`, which the resolver bounds.
  Each import is versioned and audited (`api_contract.imported`) and replaces the endpoint inventory wholesale.
  An imported contract validates requests in Observe by default: violations are recorded in the access row's `api_contract_violations` array (endpoint, field, rule, optional detail), with the `api_contract_violation` signal and `api_contract_anomaly` for unsupported keywords or bound limits; responses are unchanged unless enforcement is switched on.
  `GET /sites/{id}/api-contract/enforcement` and `PUT /sites/{id}/api-contract/enforcement` read and update the application's opt-in enforcement switches (`schema_violations` and `undeclared_endpoints`, each `observe` or `block`, default `observe`) and endpoint-scoped exceptions; a blocked violation answers 403 with the `api_contract_blocked` signal.
  See [API contract enforcement](32-api-contract-enforcement.md) and [API contract validation](../api-contract.md).
- `GET /certificates`: metadata, validity, and assignments; for ACME certificates, `renewal_due_at` is the planned renewal time and `renewal_source` is `ca` (CA ARI suggestion), `manual` or `default`, both null/omitted for uploads or before issuance.
  `POST /certificates`, `PUT /certificates/{id}`: `name`, `chain_pem`, `private_key_pem`.
  PUT replaces an uploaded certificate only.
  `DELETE /certificates/{id}` requires no assignments or active jobs.
- `GET /acme/directory?url=staging|production|<encoded HTTPS URL>`: discover CA terms.
- `GET /acme/accounts`, `POST /acme/accounts`: registration fields `directory` (`staging`, `production`, or HTTPS URL), `email`, `accept_terms: true`.
- `POST /acme/certificates`: `name`, `domains`, `account_id`, optional `challenge_type` (`http-01` by default or `dns-01`), and `dns_credential_id` for DNS-01; returns 202 after queuing issuance.
  Attach it to sites after issuance succeeds.
- `GET/POST /dns/credentials`, `PUT/DELETE /dns/credentials/{id}`: encrypted Cloudflare token management; read APIs return metadata only.
- `POST /certificates/{id}/renew`: queue immediate reissuance of an ACME-managed certificate using its saved account and HTTP-01/DNS credentials, regardless of expiration.
  Returns 202 `{id:<job_id>,certificate_id,queued:true}`.
  Uploaded PEM certificates and existing active issuance/retry jobs return 409.
  Existing material stays active until successful replacement; new key material is generated by the worker.
  Requires session/CSRF or MCP certificates scope.
- `GET /acme/jobs`, `POST /acme/jobs/{id}/retry`: newest 100 jobs with order history; retry only accepts jobs in `retry` state.
- `PUT /certificates/{id}/renewal`: set an ACME certificate's automatic renewal window with `{renew_before_days:14}` (integer 1–365).
  Null or an omitted field restores the default: the shorter of 30 days or one-third of certificate lifetime.
  A custom window equal to or longer than the entire issued lifetime falls back to one-third of that lifetime.
  Returns 200 `{id,renew_before_days}`; uploaded certificates return 409 and missing IDs return 404.
  `GET /certificates` includes nullable `renew_before_days`, `renewal_due_at` (planned renewal time: the earlier of the CA's ARI suggestion and the automatic or manual window, not a guaranteed completion; null before issuance or for uploads) and `renewal_source` (`ca`, `manual` or `default`).
  Settings are audited and retained after renewal.
  The next worker check uses the saved value; existing jobs and retry backoff are unchanged.
  Requires session/CSRF or MCP certificates scope.
- `GET /audit`, `GET /access-logs`: filtered, cursor-paginated investigation history.
  `GET /access-logs` accepts `from`/`to` (RFC3339), `site_id`, `client_ip` (exact address or CIDR), `blocked` (true/false), `status`, `rule_id`, `request_id`, `host`, `policy_id`, `path_class`, `country`, `source` (`lan` or `internet`), `kind`, `result` (`allowed`/`blocked`/`observed`), `q` (text search), `method` (case-insensitive), `min_risk_tier` (`log`/`challenge`/`block`/`long_block`) and `after_id` (only newer rows); `GET /audit` accepts `from`/`to`, `actor`, `action`, `resource`, `rule_id` and `policy_id`.
  `resource` matches the stored resource text exactly; `rule_id` and `policy_id` are positive object ids that match that resource id on `rule.*` and `policy.*` audit rows respectively, so one read joins a matched rule or changed policy to its change rows.
  All filters are optional and combine with AND; unknown parameters and malformed values return 400 instead of being ignored.
  Responses are `{rows:[...],next_cursor}` ordered newest first over a stable `(at,id)` keyset — traffic arriving while you page never shifts, duplicates or skips the captured window.
  `limit` caps each page at 200 (the default).
  `after_id` selects the other direction: rows come oldest first in ascending row-id order with an empty `next_cursor`, and the export uses that same order when `after_id` is set.
  Row ids are assigned at insert and become visible only on commit, so when replicas flush batches concurrently a row with a lower id can commit after a higher one; a follower that resumes from the greatest returned id can overlap slightly (pass a lower id) and deduplicate by `id` if it must not miss one.
  `after_id` and `cursor` cannot be combined.
  MCP requires the `evidence` scope for `GET /access-logs`; audit reads use `read`.
  See [request investigation](../request-investigation.md).
- `GET /access-logs/export?format=csv|json`: bounded CSV or JSON export of one filtered window using the same filters (no cursor or limit — the window is the whole result).
  The window is counted first: over 10,000 rows the export is rejected with 409 naming the count and the cap, never silently truncated; narrow the filters and retry.
  CSV columns are id, time, site, host, method, path class, status, blocked, response source, listener, client IP, request ID, policy, durations, rule IDs, signals and (when fingerprinting is enabled for the application) the hashed client fingerprint, plus `replica`, `sequence` and `api_contract_violations` — the emitting replica and its per-replica sequence number, so gaps line up with the loss counters, and the recorded API contract violations JSON array.
  The same metadata the listing shows, with no retained request content.
  Requires the MCP `evidence` scope.
- `GET /access-logs/{id}`: request metadata, recorded policy/custom-rule definitions, matched managed-signature metadata and only unexpired retained evidence.
  Each matched custom rule in `custom_rules` also names `created_by`, `updated_by` and `revision` (the library rule actor and revision, when the rule still exists) beside its `definition_source` and recorded `policy_id`/`policy_revision`, so a blocked request attributes its rule in the same read.
  The frozen `policy_snapshot` is omitted by default: the `event` field names the policy and its revision, and matched custom rules keep their recorded definitions, so exception drafting needs nothing more.
  The `event` also carries `api_contract_violations` when the application has an imported contract and the request recorded mismatches.
  A request inspected with the detection pack records the derived set identifier `<set>+pack:<digest>`: its curated and detection pack rules resolve while that pack revision is loaded, and `managed_pack_metadata` reports `available`, `unavailable` (curated rules still resolve when the pack rules of the recorded revision are no longer available) or `not_recorded`.
  Pass `?include_policy_snapshot=true` for the full snapshot; the MCP `get_request_details` tool exposes the same opt-in as `include_policy_snapshot:true`.
  See [request investigation](../request-investigation.md).
- `POST /request-explanations` (`explain_request` in MCP): explain whether a described request or a recorded request id would be allowed, blocked, challenged or unroutable under the present configuration, with the deciding layer, rule ids and names, score/threshold, matched request parts and offline-unknown parts.
  Read-only: no upstream request, storage or counting.
  Requires `evidence` and request-details application limits.
  See [request decision explanation](24-request-explanations.md).
- `GET /attackers` (`get_attacker_view` in MCP): group recorded requests of one period by addresses that behave alike and answer what got through, with the applications, first and last request, tried paths/rules/methods, shared signs and confidence.
  Read-only: no storage, no forwarding work, bounded by time, rows, addresses and groups with an explicit incomplete result.
  Requires `evidence`; a scoped key or administrator sees only its own applications.
  See [attacker view](37-attacker-view.md).
- `POST /protection-check` (`check_protection` in MCP): run the maintained set of harmless attack samples and ordinary requests against one application's effective policy without sending anything to it, returning `samples` counts and the `caught`, `missed` and `false_alarms` findings with each deciding layer and rule ids.
  Read-only: no upstream request, storage or counting; requires `read`.
  See [built-in protection check](34-protection-check.md).
- `GET /saved-searches`, `POST /saved-searches`, `GET /saved-searches/{id}/apply`, `PUT /saved-searches/{id}`, `DELETE /saved-searches/{id}`: named `GET /access-logs` filter sets for the investigation view, private to the calling administrator or agent key — owners never see each other's sets.
  `POST` takes `{name,filters}` using the listing filter vocabulary (`from`, `to`, `site_id`, `client_ip`, `blocked`, `status`, `rule_id`, `request_id`, `host`, `policy_id` and `path_class`); the shared live filters (`country`, `source`, `kind`, `result`, `q`), pagination (`limit`, `cursor`, `after_id`), `method` and `min_risk_tier` are not saved.
  Values are validated by the listing parser at save time, so a saved search can only reproduce a filter set the listing itself accepts, and NUL bytes in a name or a string filter value are rejected with a 400 naming the field (PostgreSQL cannot store them, so they would otherwise surface as a database failure).
  Names are 1–120 bytes, case-insensitively unique per owner (409, backed by a unique index on `(owner, lower(name))`), at most 50 saved searches per owner (400 on the 51st).
  `PUT` renames.
  `apply` returns `{id,name,filters,query}` — the exact query string to append to `GET /access-logs` — and never traffic rows, so a read-scoped key can resolve a search without the `evidence` scope the listing itself requires; the stored set is re-validated through the listing parser so an edited row fails loudly instead of silently widening the view.
  Unknown or foreign ids return 404.
  Creates, renames and deletes audit as `saved_search.created`/`renamed`/`deleted`.
  MCP: reads use the `read` scope, writes use `configuration`.
  See [request investigation](../request-investigation.md).
- `GET /config-export`: download a secret-free configuration bundle (JSON, `Content-Disposition: attachment`) covering sites and hostnames (with each application's required access gate), public certificate chains, policies with revisions and assignments, custom rules, curated managed-set references, rule-feed selections, address objects and groups, per-site header/protection/traffic settings, alert rules and the non-secret global settings (log windows, rate-state backend settings, AI provider endpoint, agent-access flag, local location, Geo source toggles).
  Private keys, ACME account keys, DNS credentials, the Cloudflare edge connection token, provider credentials, notification channel payloads, rate-state passwords, agent key material and administrator rows are never included; the bundle states this in its `secrets` field.
  Bundle files are still sensitive (hostnames, policy shapes, address objects): the routes require an administrator session and are permanently excluded from the MCP operation catalog.
  The bundle format is version 3: `access_required` records whether an application relied on its login gate and `access_exceptions` carries its open-path sign-in exceptions; version 2 bundles still import with the access-gate marker only, and version 1 bundles remain importable but carry no marker. A restore applies exceptions only when the source required access and the target already has an enabled gate, never making an application more open than the bundle described.
- `POST /config-import` (`bundle`, `dry_run`): validate and apply a bundle inside one transaction under the configuration write lock, using the same validation the dashboard APIs apply — a crafted bundle cannot bypass it.
  `dry_run:true` runs the identical path, reports `{dry_run,changes:[{section,action,name,detail}],summary,warnings,recovery:[{site,missing:[{kind,detail,action}]}]}` and mutates nothing.
  Unknown or newer bundle versions (the accepted range is versions 1–3), and bundles exported from a newer database schema, are rejected with 400.
  Entities merge by natural identity (site, certificate and policy names; built-in keys; feed URLs) as create, update or skip.
  Restored certificates carry the public chain only: re-upload private keys or renew via ACME to serve TLS; notification destinations and provider credentials are never portable and must be re-entered, with alert-rule destinations re-linked by name when a channel of the same name exists.
  An application restored without its certificate private key or access gate is saved disabled in a recovery-pending state and appears under `recovery`; see [Restored applications in recovery](23-restored-applications.md).
  See the restore drill in [backups and recovery](../deployment.md#backups-and-recovery).
- Rule lifecycle, JSON schema, traffic settings, evidence and offline replay: see [declarative rules](28-declarative-rules.md) and the [rules guide](../rules.md).
- Policy create, replace, rollback and delete payloads: see [policy write and rollback payloads](17-policy-api.md#policy-write-and-rollback-payloads).

For mutations, send `Content-Type: application/json`, `X-Requested-With: aegis-waf`, and the current `X-CSRF-Token` (except setup/login, which have no session yet).
Errors return JSON with an `error` field.
A sentence Aegis wrote for the operator also carries `operator_message: true`; responses from a proxy or an unexpected internal failure do not, so the dashboard replaces their text with fixed copy.
Database failures return 503 without claiming success; invalid input returns 400; conflicts return 409.
Malformed or mis-shaped JSON bodies are rejected with 400 naming the problem — the unknown field name, the field path and types for a wrong type, or the malformed JSON byte offset — without echoing request values.
On the routes that validate query parameters strictly, a query string the API cannot fully represent is likewise rejected with 400 naming the offending pair, so every parameter reaches the validation instead of a subset of them.
A connection loss exactly at commit can leave an ambiguous result; refresh state before repeating a create operation.

