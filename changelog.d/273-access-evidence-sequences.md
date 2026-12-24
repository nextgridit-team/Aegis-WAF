---
category: Added
title: access-evidence sequence and loss accounting, stage 1
---

- **Every access event carries a replica id and a per-replica sequence number (schema 38).** All three emission sites stamp both at emission, before the writer queue is checked, so an event dropped by a full queue still consumes its sequence — a gap in the persisted `access_logs` sequence is detectable by any reader. Stored rows, the CSV/JSON export, the stdout security-telemetry stream and evidence re-exports all carry `replica` and `sequence`, with a composite index on `(replica, sequence)`.
- **Drops are counted by cause.** The single dropped counter becomes `queue_full`, `database_unavailable` and a `crash_recovery` bucket that stays zero until the stage-2 replay work lands. The invariant each replica satisfies is `generated = persisted + dropped`.
- **The counters are surfaced everywhere.** `GET /api/status` reports `dropped_access_logs`, `dropped_access_logs_by_cause` and `access_events_generated`; the dashboard overview aggregates the same per-replica numbers from heartbeat rows; Prometheus exposes `aegis_access_logs_dropped_by_cause{cause}` and `aegis_access_events_generated` alongside the existing total. A new `access_log_loss` alert kind (global-only, like `management_plaintext_non_loopback`) fires on any events a replica lost in the window, with per-replica counts and causes in the details, evaluated from heartbeat deltas.
- **No new loss can hide.** Queue-full drops at the three emission sites, batch insert failures and writer-drain failures all increment their cause counter; the sequence numbers the dropped events consumed make the loss visible in the row data too, not only in the counters.
- **Upgrade note.** Existing rows backfill with `replica ''` and `sequence 0`; gaps in historical rows are not asserted. Delivery, fault-injection and crash-replay instrumentation are stage 2 (tracked separately).
