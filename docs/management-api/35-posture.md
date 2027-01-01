## Posture summary

`GET /posture?site_id=<application id>` (MCP tool `get_posture`, required scope `read`) is one bounded snapshot of one application's posture: its assigned policy, the current 15-minute traffic against a trailing 4-hour baseline, the busiest rule ids and the open alert count.
The MCP tool takes `{"site_id": <application id>}` and reaches the same handler; `management_read` reaches the route directly; the required MCP scope is `read`, and a scoped key or administrator needs the application in its application scope.

- Parameters: `site_id` is required and must be a positive application id.
  Unknown or malformed parameters return 400; an application that does not exist answers 404; an application outside the caller's application scope returns 403.
- Response: `{site_id,at,policy,current,baseline,deltas,top_rules,open_alerts}`.
  `at` is the database time the snapshot read.
  `policy` is the first assigned policy in evaluation order (smallest `priority`, then policy id) as `{id,revision,mode}`, or `null` when no policy is assigned.
- `current`: the last 15 minutes for the application: `minutes` (15), `requests`, `blocked`, `clients` (distinct client addresses), `upstream_5xx`, `mean_duration_ms` and `signals`.
  `upstream_5xx` counts responses with status 5xx from the upstream or gateway connection failures (`response_source` `upstream` or `gateway_error`); WAF-generated responses are excluded.
  `mean_duration_ms` is the mean request duration rounded to one decimal.
  `signals` holds up to the eight most frequent recorded signals and their request counts.
- `baseline`: the four hours immediately before the current 15-minute window (`minutes` 240) as average counts per 15-minute window: `requests_per_15m` and `blocked_per_15m`.
  When the application has no recorded request in that baseline window, `fallback` is true and the baseline equals the current window's counts; otherwise `fallback` is false.
- `deltas`: `requests` and `blocked` are the current counts divided by the matching baseline per-15-minute rate, rounded to one decimal, or `null` when the baseline rate is zero.
- `top_rules`: up to ten `[rule_id, count]` pairs for rule ids matched on blocked or observed requests in the current window, most frequent first, ties by rule id.
- `open_alerts`: alerts attributed to the application (`site_id`) that are neither acknowledged nor cleared.
- The read uses one read-only repeatable-read database snapshot with an eight-second deadline and bounded range scans; the default answer is at most 4 KB.
