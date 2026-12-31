---
category: Fixed
title: Unchecked errors in records, alerts and statistics are handled
---
- **Stored records, alert configuration, dashboard heartbeats and background maintenance now handle their errors instead of discarding them.** Failed encodings are returned with context, background cleanup, status and rollback failures are logged, `pgx.ErrNoRows` checks use `errors.Is`, and a failed access-log export write is reported rather than treated as success.
