---
category: Fixed
title: Background workers wait for schema setup and a starting replica no longer deadlocks against a running one
---
- **Workers no longer query tables before the schema setup has created them.** Alert evaluation, notification delivery, traffic minute aggregation, key rotation, the access-log writer and the configuration loop all wait for schema initialization to finish before their first database statement. Events logged while the schema is still being prepared stay queued and are stored once it exists.
- **A starting replica on an up-to-date schema runs no schema statements.** Schema initialization applies the embedded schema only while a version marker below the current schema version is missing, so a replica starting beside another running replica takes no table locks against that replica's workers.
- **A schema setup aborted as a deadlock victim is retried a bounded number of times.** A setup on an older database can still meet a running replica's workers; PostgreSQL deadlock aborts (and serialization failures) retry up to three times with a short pause before the start fails or the next refresh tries again.
- **Evidence.** A new startup test starts the real worker set on an empty database and on the previous schema version while another session holds the migration lock, and asserts that the database reports no error and that a request answered during startup still reaches the access log.
- **Upgrade note.** No operator action; a replica starting during a rolling update waits for the migration lock as before and applies the schema only when the database is older.
