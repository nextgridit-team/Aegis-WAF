---
category: Changed
title: Live traffic aggregates follow the caller's application scope
---
- **Scoped live-traffic reads.** The per-application fields of `GET /api/live-traffic` — `application_totals` and `application_status` — now follow the caller's application scope, like every other read: a dashboard account or API/MCP agent key whose authority covers only some applications receives entries for those applications only, selected application or not. Unscoped callers keep the workspace-wide aggregates the Live traffic flow panel is built on, and the events feed, the one-application detail read and the dashboard are unchanged.
