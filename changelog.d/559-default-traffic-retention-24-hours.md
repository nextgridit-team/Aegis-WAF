---
category: Changed
title: New installations keep traffic logs for 24 hours by default
---
- **New installations keep traffic logs for 24 hours by default.** Traffic logs and captured samples now default to 24 hours on a fresh installation (1–8,760 hours configurable, shared by all applications and replicas); administrative audits keep the separate 720-hour default. Existing installations keep their stored value, including the former six-hour default. Schema 48 changes only the `log_settings.retention_hours` column default and never rewrites the stored row; an upgrade test starts from a stored six-hour value and confirms it is unchanged.
- **Upgrade note.** Change the window under **System → Logs & retention** or with `PUT /api/log-settings`; the audit window must stay at least as long. Measured PostgreSQL 18.6 storage is about 84 MiB per 100,000 stored requests including all `access_logs` indexes (90% allowed and 10% blocked synthetic rows). At 10 requests per second, a six-hour window holds about 216,000 requests (about 180 MiB) and the 24-hour default holds about 864,000 requests (about 720 MiB); optional captured samples add to this.
