## Global log retention

`GET /log-settings` returns the shared `retention_hours` (default 24 on new installations, keeping an existing installation's stored value; range 1–8760), the separate `audit_retention_hours` (default 720, range 1–8760, never below `retention_hours`) and optimistic `revision`; `last_export_at`, `last_cleanup_at`, `export_error`, `cleanup_error`; pending access/audit export booleans; `unexported_access_logs` / `unexported_audit_events` backlog counts; cumulative `access_deleted`, `audit_deleted`, `evidence_deleted`; combined `log_storage_bytes` including indexes/reusable space;
and current-replica `dropped_stdout_logs` / `dropped_database_logs` counters.

`PUT /log-settings` requires `{retention_hours:24,audit_retention_hours:720,revision:1}` and Configuration scope (or an authenticated administrator with CSRF).
Stale revisions return409; invalid ranges return400, as does an `audit_retention_hours` below `retention_hours` — the audit window is a forensic floor over the traffic window.
Omitting or zeroing `audit_retention_hours` keeps the current audit window.
A successful transaction updates the configuration version and records `logging.retention.updated` without secrets.
There is no synchronous purge.
Traffic-log cleanup applies to access logs and request samples across replicas; administrative audits are deleted on the audit window, which can keep them past traffic deletion.
The traffic window is a ceiling for samples: a longer application capture expiry never extends sample life beyond it.
Existing access/audit records must be exported to stdout before deletion; successful stdout writes do not acknowledge SIEM receipt.
Alerts, configuration revision history, Docker rotation and external collector retention are separate.
Storage pressure sampling keeps at most the newest 1,440 rows (24 hours at one sample a minute) in `storage_samples` and never changes retention or deletes traffic data automatically.
See [logging and delivery behavior](../logging.md).

