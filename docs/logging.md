# Logs, collection and retention

Aegis sends completed public requests, committed administrative audits, MCP tool completions and application diagnostics to container stdout as one-line JSON. Ordinary allowed requests are included. Use **System → Logs & retention** to choose how much history Aegis keeps in PostgreSQL. On new installations, traffic logs and captured samples keep **24 hours by default** (1 to 8,760 hours, shared by all applications and replicas); an existing installation keeps its stored value, including the former six-hour default. Administrative audits keep a separate forensic window, **720 hours by default**, that is never allowed below the traffic window.

Database retention does not configure Docker, the host journal or a SIEM. Configure a collector and its own retention if you need longer history. No external destination is enabled automatically.

Retained rows are navigable, not just stored. In **Audit & requests**, the **Requests** view filters the access log by application, decision, status, client IP or CIDR, request ID, host, rule, policy, path class and a from/to time window, with cursor-based paging that stays stable while new traffic arrives; the **Audit trail** view, at `#activity/audit`, filters the administrative audit trail by actor, action, resource text, rule ID, policy ID and time window (`GET /api/access-logs`, `GET /api/audit`). A filtered window exports to CSV or JSON through `GET /api/access-logs/export`, bounded at 10,000 rows — a larger window is rejected with the row count, never silently truncated, and exports carry only listing metadata (no request bodies, headers or captured samples). Retention still bounds what any of these can return: a six-hour traffic window does not provide a 24-hour investigation history.

## Event types

| Record | Identification | Contents |
| --- | --- | --- |
| Ordinary request | `event:"http_access"` | Request ID, client IP, application/host, selected policy, status, response source, listener for a framing refusal, duration and available region/country. Includes upstream errors, redirects, ACME responses and pre-handler framing refusals. |
| Security decision | `waf_block`, `waf_observe`, `waf_allow` | The same metadata plus rule/signature IDs, signals and the decision. Explicit full WAF bypass is `waf_allow`. An upstream 403 alone is not a WAF block. |
| Administrative audit | `event:"admin_audit"` | Stable audit ID, original timestamp, actor, action and resource; emitted only after its database transaction commits. |
| MCP completion | `event:"mcp_action"` | Tool, status, key ID and duration, without tool arguments, response bodies or credentials. |
| Application diagnostic | `level` and `msg` | Startup, runtime errors and background-worker diagnostics. These do not all have an `event` field. |

One access record is produced when a public request finishes; a long-lived stream is logged when it ends. Requests rejected before a site is selected have no site/policy assignment. This is HTTP request logging, not a packet ledger or a log of every management-page read. Malformed connections that never reach the public handler cannot produce a completed-request record; the request framing guard writes a bounded pre-application row for each ambiguous-framing refusal (see [request framing](request-framing.md)).

The request path applies the policy and forwards, blocks or redirects before attempting a **nonblocking** logging enqueue. An asynchronous worker enriches metadata and emits stdout. A separate bounded database queue persists batches, so a slow database does not stall stdout processing. Neither sink is called synchronously from the forwarding goroutine. Optional JSON evidence uses a bounded tap while the upstream consumes the body; it does not read ahead to prepare a log. Actual inspection can still require bounded synchronous body reads.

## Security event schema and collection

Request records use [security-events.schema.json](security-events.schema.json), including ordinary `http_access` records. Audits use [audit-events.schema.json](audit-events.schema.json).

```json
{"schema_version":1,"timestamp":"2026-10-27T12:00:00Z","event":"waf_block","action":"blocked","request_id":"example-request-id","host":"app.example.com","site_id":3,"site_name":"Customer portal","client_ip":"198.51.100.24","policy_id":2,"policy_revision":4,"method":"GET","path_class":"/login","status":403,"response_source":"waf","duration_ms":1,"rule_triggered":["crs:942100"],"matched_payload":null,"matched_payload_source":"disabled","payload_truncated":false,"rule_ids":[],"signature_ids":[942100],"signals":[]}
```

| Field | Meaning |
| --- | --- |
| `schema_version` | Contract version, currently `1`. Optional fields added later (`path_class`, `user_agent`) stay within version 1; consumers must ignore unknown fields. |
| `timestamp` | Original event time in UTC; stdout `time` is emission time. Historical exports can have much older timestamps. |
| `request_id` | Stable request correlation/deduplication ID. Also shown in request details. Legacy imported records use `access:<database ID>`. Assigned at request start and returned to the visitor as the `X-Request-ID` response header on every public response — denials and gateway errors included — so the row can be located from what the visitor quotes. |
| `event` / `action` | `http_access` / `allowed`, `waf_block` / `blocked`, `waf_observe` / `observed`, or `waf_allow` / `allowed`. Allowed means the gateway permitted forwarding, not that the upstream succeeded. |
| `client_ip` | Resolved identity after configured trusted-proxy checks; an early row with no configured application for its host (unknown hostname, configuration unavailable) has only the socket peer. |
| `client_fingerprint` | Present only for applications with client TLS fingerprinting enabled: a site-scoped keyed HMAC of the connection's JA4 fingerprint, never the raw value. Application-auth rows (OIDC/LDAP login and callback events) never carry it — they are pre-routing events without a protection context. |
| `host`, `site_id`, `site_name` | Requested hostname and application context, when available. Historical records may lack names. |
| `path_class` | Present on every request record; empty only when no request path was parsed (for example a framing refusal). The normalized path class strips the query string and fragment and replaces numeric, UUID and long hex segments with `{id}`, `{uuid}` and `{hash}`. It is on by default; static path segments are recorded as written and can still contain personal data, so treat path classes as potentially identifying metadata. |
| `user_agent` | Present only on live events when the deployment sets `SECURITY_EVENT_USER_AGENT=true`, and absent from historical database backfill. Bounded to 512 bytes, repaired to valid UTF-8 and with Unicode control characters escaped as visible text. Off by default because a browser string is identifying metadata. |
| `policy_id`, `policy_revision`, `policy_name` | Selected policy context. |
| `country`, `region_code`, `region_name` | Available enrichment; empty when unknown. |
| `rule_triggered` | Deduplicated identifiers such as `custom:<id>`, `crs:<id>`, `signal:<name>`, `network:<decision>` and `inspection:<state>`. Matches are context, not a claim that every match independently caused the action. |
| `matched_payload` | Nullable opt-in redacted request context, limited to 2 KiB; not a guaranteed exact matched-byte string. |
| `matched_payload_source` / `payload_truncated` | `disabled`, `unavailable` or `redacted_request_context`, and whether the text was shortened. Treat it as text, not necessarily complete embedded JSON. |
| `rule_ids`, `signature_ids`, `signals` | Stable arrays, including empty arrays. API contract validation adds `api_contract_violation`, `api_contract_anomaly` on a fail-closed anomaly, and `api_contract_blocked` when enforcement refuses the request; a request forwarded with a valid application sign-in session adds `application_session`. |
| `api_contract_violations` | Present when an imported API contract recorded mismatches: endpoint, field, rule and optional fixed detail. Request values are not included. |
| `response_source`, `status`, `duration_ms` | Response origin, HTTP status and duration. A terminated stream can retain the status already sent. |
| `listener` | The public listener (`http` or `https`) when the row was written by the request framing guard before `net/http` parsed the request; empty on rows written inside a routed application. |

Audit records have `schema_version:1`, `event_id:"audit:<database ID>"`, `audit_id`, `timestamp`, `actor`, `action` and `resource`. Use deployment identity plus `event_id`/`request_id` for deduplication across replicas; IDs alone do not identify independent installations.

Metadata is always emitted. No raw URL path/query, request body, authorization header, cookie or private key is added to request stdout records. `path_class` is on by default: it is the normalized path only, without the query string or fragment and with numeric, UUID and long hex segments replaced, but static path segments can still hold personal data. `user_agent` is off by default; set `SECURITY_EVENT_USER_AGENT=true` to add a bounded, control-character-escaped browser string to live events only (historical database backfill cannot include it). Query strings, bodies, cookies and authorization values are never added. For optional payload context, enable **Traffic → Capture settings → Include retained redacted samples in security events**, plus evidence capture and field allowlists. Sampling, redaction and size caps still apply. The deprecated `security_events_disabled` API field no longer suppresses metadata; existing `true` values continue to suppress sample export until an administrator changes capture settings. Historical database backfill exports metadata only, never old content samples. See [privacy controls](security-tuning.md#structured-events-and-privacy).

For a local view:

```sh
# All JSON application records, including ordinary requests and audits.
docker compose logs --no-color --no-log-prefix app | jq -Rc 'fromjson?'

# Only WAF blocks.
docker compose logs --no-color --no-log-prefix app | jq -Rc 'fromjson? | select(.event == "waf_block")'
```

Point Filebeat, Fluent Bit, an OpenTelemetry collector or your SIEM agent at the container stream. Decode the application JSON after any Docker envelope your collector supplies. In Loki, apply `| json` then `| event="waf_block"` to the application stream. PostgreSQL container diagnostics remain a separate container stream in PostgreSQL's own format.

Example SIEM triggers built from the request fields (apply your own time window in the collector; the Docker stream below is bounded by driver rotation):

```sh
# 1. Many distinct clients blocked on one path class, e.g. login guessing.
docker compose logs --no-color --no-log-prefix app \
  | jq -Rr 'fromjson? | select(.event == "waf_block" and .path_class == "/wp-login.php") | .client_ip' \
  | sort | uniq -c | awk '$1 >= 10'

# 2. One browser string across many client addresses (requires SECURITY_EVENT_USER_AGENT=true).
docker compose logs --no-color --no-log-prefix app \
  | jq -Rr 'fromjson? | select(.user_agent != null and .user_agent != "") | [.user_agent, .client_ip] | @tsv' \
  | sort -u | cut -f1 | uniq -c | awk '$1 >= 5'

# 3. One client blocked across many path classes, e.g. a scanner.
docker compose logs --no-color --no-log-prefix app \
  | jq -Rr 'fromjson? | select(.event == "waf_block" or .event == "waf_observe") | [.client_ip, .path_class] | @tsv' \
  | sort -u | cut -f1 | uniq -c | awk '$1 >= 10'
```

## Retention and upgrades

The traffic-log window covers access metadata and optional request evidence. Administrative audits are governed by the separate audit window. Evidence uses the shorter of the application capture expiry and the current traffic window — the global window is a **ceiling**: a site's longer capture expiry never extends sample life beyond it, and APIs, replay and simulation cannot read samples beyond that window even if physical cleanup is delayed. Alert history and configuration revision history have separate lifecycles. Backups and exported copies are not deleted by this setting.

The audit window is a forensic floor: it must be at least the traffic window and keeps administrative audit events past routine traffic deletion, so a short traffic window never silently shortens the audit trail. Raising the traffic window above the current audit window requires raising the audit window in the same change; the API rejects the combination with 400.

Reducing retention makes older records eligible for automatic deletion. It does not delete everything in the same management request. Dashboard history and replay depend on available retained data; choosing a shorter window, such as six hours, does not provide a 24-hour investigation history.

The upgrade keeps the retention value already stored in an existing installation, including the old six-hour default; only a new installation starts at 24 hours. Change the setting under **System → Logs & retention** or with `PUT /api/log-settings`; the audit window must remain at least as long. For disk sizing, the shipped schema with 100,000 stored requests (90% allowed and 10% blocked rows, including all `access_logs` indexes) measured about 84 MiB on PostgreSQL 18.6. At 10 requests per second, a six-hour window holds about 216,000 requests (about 180 MiB) and the 24-hour default holds about 864,000 requests (about 720 MiB). Optional captured samples add to this in `traffic_evidence`.

Before deleting an access or audit record, Aegis requires a successful stdout export. Live access events are normally emitted before their database write. Committed audits and pending stored access records are exported in batches of 250 per type, coordinated with PostgreSQL row locks across replicas. Upgrading backfills existing stored metadata before it becomes eligible for deletion. Previously emitted records from older versions may be exported again because those versions did not track delivery.

A persistently failing stdout sink therefore retains rows indefinitely by design — deletion is export-gated. While that backlog exists it is visible, not silent: **System → Logs & retention** shows an unexported backlog row per table, `GET /api/log-settings` reports `unexported_access_logs` / `unexported_audit_events`, and Prometheus exposes `aegis_stored_logs_unexported{table="access_logs"|"audit_events"}` gauges sampled by the maintenance worker. A failed sample increments `aegis_backlog_sample_failures` and warns once per failing episode instead of silently freezing the gauges at their last value. The stored `export_error` / `cleanup_error` text includes the bounded underlying error class, so a broken sink is distinguishable from other cleanup failures.

Cleanup uses database coordination, bounded transactions and catch-up passes when a batch limit is reached. Normal checks settle to a five-second interval when caught up. Database outages, export failures, an upgrade backlog or insufficient storage throughput can extend physical retention. This is a retention target, not a guaranteed hard disk-size cap. Deleted PostgreSQL space becomes reusable; files do not necessarily shrink immediately.

**System → Logs & retention** shows both retention windows, export backlog, last checks, cleanup totals/errors, table size and current-replica drop counters. The management API exposes the same state at `GET /api/log-settings`; revision-checked changes use `PUT /api/log-settings`. [API contract](management-api/18-log-retention.md#global-log-retention).

Storage pressure watches the database disk without changing retention. `DATABASE_VOLUME_PATH` names a folder on the database volume for free-space sampling; the shared, bounded `storage_samples` table (newest 1,440 rows, one sample a minute) feeds the storage metrics, the `storage` section of `GET /api/status` and the `storage_pressure` and `storage_growth` alert rules. Nothing is deleted automatically and retention is never shortened.

## Delivery and failure behavior

The access intake queue holds 8,192 events; the database queue holds eight batches of at most 1,000 events (64 batches with the spool below). At most 64 optional evidence captures can be pending per replica. Saturation drops records or samples instead of waiting in forwarding or starting unbounded goroutines. Without the spool, a database outage can lose dashboard history while already emitted stdout records remain available to collectors, and process crashes can lose queued records.

Setting `ACCESS_SPOOL_DIR` (an absolute path on a local disk) enables the access spool: every flushed batch is appended to a segment file and fsynced **before** the database write is attempted. A database outage then backs up into the spool — delivery retries at most once per second — instead of losing dashboard history, and a graceful shutdown or process crash leaves undelivered batches spooled for delivery after restart. The spool is bounded by a byte cap (`ACCESS_SPOOL_MAX_BYTES`, 64 MiB by default, 1 MiB–1 GiB) and a record age cap (`ACCESS_SPOOL_MAX_AGE`, 24 h by default, 1 m–168 h); a batch that would exceed the byte cap or a record past the age cap is dropped and counted by cause, never silently. The append cost — one write plus one fsync per flushed batch of up to 1,000 events — lands on the database writer worker; the forwarding goroutine never touches the spool.

Spooled delivery is idempotent. Each access row carries a fresh per-request id assigned at enqueue time; records replayed after a restart (a crash between the database commit and the segment deletion) skip ids already stored. A segment is deleted only after every record in it is stored, and the active append segment is never deleted. A process kill cannot lose an fsynced record; a power loss can tear the record tail being written, which the length prefix and CRC detect at the next start — the tail is truncated and its declared event count is reported as a loss.

Stored export is at least once: a crash or database commit failure after a successful stdout write can cause a replay. Failed exports remain stored and ineligible for access/audit cleanup. A successful stdout write is **not** a Docker durability or SIEM receipt acknowledgement. Docker rotation, collector outages or a full disk can still lose exported history. There is no persistent local application spool unless `ACCESS_SPOOL_DIR` is set; see the paragraphs above for its bounded, cause-counted guarantees.

Graceful shutdown drains HTTP handlers, access logging and a final bounded stored-log export. A permanently blocked OS stdout write is not cancellable by a Go context; Docker's stop deadline still applies. Transactional administrative mutations fail when their audit cannot commit. These guarantees differ from best-effort access logging.

`/api/status` reports dropped access persistence, stdout drops/failures and evidence samples, plus an `access_spool` object (enabled, bytes, pending events, caps) and per-cause spool loss counts (`dropped_spool_overflow`, `dropped_spool_expired`, `dropped_spool_corrupt`, `dropped_spool_write_failed`) when the spool is enabled. [Prometheus metrics](observability.md) expose the current replica's logging loss counters, including the spool by-cause split. A sink failure may later be recovered by stored export, so stdout failures are not an exact permanent-loss count. Supervised workers contain recoverable panics, log a constant diagnostic without panic contents and restart with backoff. Fatal runtime errors such as OOM remain outside this containment.

## Docker and SIEM history

The supplied Compose file uses Docker's `json-file` driver with `max-size:100m` and `max-file:5` for the app. This bounds local container history by size, not hours; busy systems can rotate through it quickly. Override `AEGIS_DOCKER_LOG_MAX_SIZE` / `AEGIS_DOCKER_LOG_MAX_FILES`, or configure your preferred supported logging driver and collector. Recreate the app container for driver/rotation changes to take effect.

Aegis's database window does not change those driver settings. Docker does not automatically archive rotated records into another system log. Ship them before rotation if you need long-term history. See Docker's [JSON-file driver](https://docs.docker.com/engine/logging/drivers/json-file/) and [logging configuration](https://docs.docker.com/engine/logging/configure/) for rotation, delivery mode and driver behavior.
