# Metrics and structured security events

Aegis writes JSON to container stdout and exposes Prometheus metrics on the **management listener**. No monitoring container or external collector is required to run the gateway.

## Prometheus access

Open `/metrics` using your authenticated dashboard session, or configure a scraper with a source-restricted **Read** API key created in Agent access. Remote bearer authentication requires HTTPS and uses the socket peer, not forwarded headers. The MCP endpoint can remain disabled; revoking/expiring the key immediately removes metrics access too. Keys are shown once and stored as hashes. Session/key authorization requires PostgreSQL; database failure returns 503 rather than exposing metrics without authorization.

`/api/metrics` exposes the same format to authenticated sessions and permitted MCP `management_read` reads. Protected application listeners do not expose gateway metrics: an application's own `/metrics` path follows its normal routing and policy. Exposition uses no-store responses, limits concurrent scrapes to four per replica and bounds scrape handling to five seconds.

Example Prometheus scrape configuration (use a read key with the scraper's source address allowed):

```yaml
scrape_configs:
  - job_name: aegis
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /run/secrets/aegis_metrics_key
    static_configs:
      - targets: [aegis-1.example.com:9090, aegis-2.example.com:9090]
```

For a private CA, configure the scraper's `tls_config.ca_file`. Scrape each replica directly; scraping only a load-balanced address rotates between independent counters and cannot produce accurate cluster totals. Use a shared monitoring system to aggregate them. Counters reset on process restart and are not stored in PostgreSQL.

## Metric meanings

| Metric | Labels | Meaning |
| --- | --- | --- |
| `aegis_requests_total` | `status`, `rule_id` | Completed public HTTP requests, counted once per request. Includes unknown-host and HTTP-01 handling; excludes TLS handshakes that fail before HTTP and management requests. |
| `aegis_decisions_total` | `action` | Allowed, blocked or challenged decisions, independent of the HTTP status. |
| `aegis_inspection_duration_seconds_bucket` | `phase`, `le` | Histogram for request inspection, buffered response/header inspection, or each streaming window. Includes bounded body reads/counter checks; excludes the upstream round-trip wait. |
| `aegis_inspection_reservations_in_use` | — | Shared managed-signature inspection reservations currently held on this replica, out of 64. |
| `aegis_mcp_actions_total` | `tool`, `status` | Dispatched tool calls completed successfully, returned an error or had a contained panic. HTTP authorization failures before tool dispatch are not tool calls. |
| `aegis_access_logs_dropped` | — | This replica's dropped access-log count since startup. |
| `aegis_access_logs_dropped_by_cause` | `cause` | The same loss split by coarse cause: `queue_full`, `database_unavailable`, `crash_recovery` — with a spool configured, a batch the spool refused or failed to write counts as `database_unavailable`, and events dropped while the spool was replayed (a torn tail found after a restart, or a record past the spool's age cap) count as `crash_recovery`. The fine-grained spool reasons — `spool_overflow`, `spool_expired`, `spool_corrupt`, `spool_write_failed` — are additional label values behind those coarse causes. |
| `aegis_access_events_generated` | — | Access events this replica stamped with a sequence number since startup, whether persisted or dropped; per-replica `generated = persisted + dropped`. |
| `aegis_access_spool_bytes` | — | Bytes currently held by the access spool; shrinks as PostgreSQL accepts drained segments. |
| `aegis_access_spool_pending_events` | — | Access events spooled to disk and not yet stored in PostgreSQL. |
| `aegis_stored_logs_unexported` | `table` | Stored log rows still waiting for a successful stdout export (`access_logs` / `audit_events`); grows while the export sink is broken. |
| `aegis_backlog_sample_failures` | — | Failed samples of the unexported-backlog gauges since startup; while failing, those gauges hold their last value. |
| `aegis_storage_sample_failures` | — | Failed samples of the database storage gauges since startup; while failing, those gauges hold their last value. |
| `aegis_database_size_bytes` | — | Size of the current PostgreSQL database from the shared log-maintenance sample; always reported while the sample is fresh. |
| `aegis_database_volume_total_bytes` | — | Total bytes of the configured database volume filesystem (`DATABASE_VOLUME_PATH`); absent when the volume is unavailable. |
| `aegis_database_volume_free_bytes` | — | Available bytes on the configured database volume filesystem; absent when the volume is unavailable. |
| `aegis_database_volume_used_percent` | — | Percent of the configured database volume filesystem in use; absent when the volume is unavailable. |
| `aegis_database_growth_bytes_per_hour` | — | Database growth per hour measured over the last hour of stored samples; absent until enough samples exist. |
| `aegis_database_expected_full_hours` | — | Hours until the configured volume is full at the measured growth rate; absent when free space is unreadable or growth is not upward. |
| `aegis_configuration_version` | — | This replica's active configuration version. |
| `aegis_open_connections` | — | Public connections currently admitted across both public listeners. |
| `aegis_connection_limit` | — | Configured total public connection limit. |
| `aegis_connection_limit_per_address` | — | Configured per-address public connection limit; configured trusted-proxy addresses are exempt. |
| `aegis_connections_refused_total` | `reason` | Public connections refused by connection admission since startup, by cause: `total`, `per_address` or `memory`; refusals happen before TLS and HTTP and add no access rows. |
| `aegis_connection_memory_pressure` | — | 1 while container memory pressure refuses new public connections, 0 otherwise. |

The official Go client also exposes process/Go-runtime metrics such as CPU consumption, resident memory and garbage collection. These cover the application process, not PostgreSQL or the host's other services.

## Database storage samples

The log-maintenance worker samples PostgreSQL and, when `DATABASE_VOLUME_PATH` names a readable folder on the same volume, that filesystem's total and available space (`statfs`, matching `df`). One shared sample per minute is stored in the bounded `storage_samples` table — the newest 1,440 rows are kept and older rows are pruned, so at most 24 hours of history exist. Replicas coordinate through an advisory lock, so all of them read the same sample and the storage alerts evaluate one shared reading. The storage gauges read this replica's snapshot of the newest sample, refreshed by the maintenance worker; a failed sample warns once per episode, leaves the gauges at their last value and increments `aegis_storage_sample_failures` so a stale reading stays distinguishable from a fresh one. Without a configured or readable folder the volume gauges are absent and only `aegis_database_size_bytes` is reported. The same reading appears under `storage` in `GET /api/status` (see the management API reference); when that request's storage read fails, the endpoint still returns the rest of the status payload with the last worker snapshot, or `state: unavailable` when no snapshot exists yet. Sampling never changes retention or deletes traffic data.

## Per-endpoint cost of protection

Every access row records `upstream_us`, the measured wall time of the forwarding leg (the proxy call to the upstream application) with the WAF's own buffered response-inspection time subtracted, so that time is attributed to WAF-added rather than to the upstream, alongside the existing total `duration_ms`. WAF-added time falls out as the difference — total minus upstream, computed over forwarded requests only. Streaming inspection windows are sampled separately (`aegis_inspection_duration_seconds`, phase `stream_window`) but are not subtracted from `upstream_us`: a window runs while the proxy copies the body, so on streaming responses the forwarding leg — and therefore `upstream_us` — spans the whole stream and includes window inspection. WAF-added time on streaming responses understates the WAF's own work by that amount. Requests the gateway answers itself (blocks, challenges, HTTPS redirects) never reach the forwarding leg and record zero upstream time. The endpoint-cost lookback is capped by the configured log retention (24 hours by default on new installations): a larger `hours` request returns only the retained range.

The dashboard shows a "Cost of protection" panel per application: request count, blocked count, p50/p95 total milliseconds and p50/p95 WAF-added milliseconds per endpoint, plus the most frequently matched rules. The same aggregates are available as `GET /api/endpoint-costs` (see the management API reference).

Endpoints are grouped by normalized path class so dynamic segments do not explode the report: numeric segments become `{id}`, UUIDs become `{uuid}` and long hexadecimal identifiers become `{hash}`; query strings and fragments are excluded. Cardinality is bounded per replica — at most 256 distinct classes per application (and 256 tracked applications), with anything beyond folding into `other`. The inspection-phase histogram `aegis_inspection_duration_seconds` is unchanged: it still measures WAF inspection phases with the upstream round trip excluded.

Request attribution chooses one primary match: lowest custom rule ID, otherwise lowest CRS detection ID, otherwise fixed `network`/`bot`/`signal`/`none` categories. `unrouted` and `acme` describe those public handlers. It is not a complete match inventory; use request details/logs for every match. Request-series creation caps at 4096 status/rule pairs, with at most 501 additional status/`other` overflow series. No IP, URL, hostname, payload, arbitrary tool name or combined list of rule IDs becomes a metric label. Unknown MCP tool names collapse to `unknown`.

Long-lived streams count when they end. A stream terminated after output may retain status 200 while `aegis_decisions_total{action="blocked"}` increases. A challenge returning 403 is `challenged`, not proof that the sender was malicious. Observe matches can have successful HTTP status; rules alone do not prove traffic legitimacy. Inspection windows are separate samples, so histogram counts are not request counts. Queued logging loss does not suppress in-memory request metrics.

Example queries:

```promql
sum(rate(aegis_requests_total[5m]))
sum by (status) (rate(aegis_requests_total[5m]))
sum(rate(aegis_decisions_total{action="blocked"}[5m]))
histogram_quantile(0.99, sum by (le) (rate(aegis_inspection_duration_seconds_bucket{phase="request"}[5m])))
sum by (tool, status) (rate(aegis_mcp_actions_total[5m]))
```

## JSON security and administrative events

[Security event schema and privacy controls](logging.md) describe `http_access`, `waf_block`, `waf_observe`, `waf_allow` and committed `admin_audit` records, including timestamp, client IP, rule attribution, action and optional bounded/redacted request context. Enforcement/forwarding precede a nonblocking logging enqueue; a worker emits stdout and a separate bounded queue persists batches. Slow database writes do not stall stdout. `aegis_stdout_logs_dropped` reports current-replica intake drops/stdout failures; persistence losses retain the existing dropped-access metric. Global traffic-log retention is configured under System and defaults to 24 hours on new installations (existing installations keep their stored value); administrative audit history uses a separate, longer window (default 720 hours) — see [the logging guide](logging.md). Neither controls Docker or SIEM history. Events can be lost under saturation or crashes; with the optional access spool enabled, flushed batches are durable on disk first and losses are bounded and counted by cause. Scrape counters and inspect drop counts rather than treating the log as a guaranteed durable packet ledger.

MCP completion records add `event:"mcp_action"`, `timestamp`, bounded `tool`, `status`, `agent_key_id` and `duration_ms`. They omit arguments, response bodies, credentials and panic contents. A contained tool panic returns an error asking the agent to refresh state before retrying; it does not claim that an ambiguous preceding mutation was rolled back. Security-relevant management mutations retain their existing transactional PostgreSQL audit events. Container collectors can ship JSON to Loki, Fluent Bit, Datadog or a SIEM using their own retention/residency controls.

Instrumentation uses the pinned official [Prometheus Go client](https://github.com/prometheus/client_golang/releases/tag/v1.25.0). No inference, agent call or log-collector network operation runs on the forwarding path.
