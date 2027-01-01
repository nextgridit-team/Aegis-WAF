---
category: Added
title: Per-application posture summary for agents
---
- **Posture summary.** `GET /api/posture?site_id=<id>` and the MCP tool `get_posture` (Read permission) return one application's policy (`id`, `revision`, `mode`), the current 15-minute `requests`, `blocked`, `clients`, `upstream_5xx`, `mean_duration_ms` and `signals`, the trailing 4-hour `baseline` (`requests_per_15m`, `blocked_per_15m`) with `deltas`, up to ten `top_rules`, and the `open_alerts` count. When the application has no recorded request in the 4-hour baseline window, the baseline falls back to the current window's counts and `fallback` is true. The read uses one bounded database snapshot, enforces the caller's application scope, and the default answer is at most 4 KB.
