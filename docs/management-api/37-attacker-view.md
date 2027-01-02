## Attacker view

`GET /attackers` (MCP tool `get_attacker_view`, required scope `evidence`) groups recorded requests of one period by the addresses that behave alike and answers what got through.

It is read-only: it reads only stored access-row metadata through one bounded query, stores nothing new, and never runs on the forwarding path.
The MCP tool takes an optional filter object and reaches the same handler; `management_read` reaches the route directly; a scoped key or scoped administrator sees only its own applications.

- Parameters: `minutes` is one of `1`, `5`, `15`, `30` or `60` (default `30`).
  The shared live filters apply: `site_id`, `country`, `source` (`lan` or `internet`), `client_ip` (exact address or CIDR), `kind`, `rule_id`, `result` (`allowed`, `blocked` or `observed`), `q` and `exclude_local`.
  Unknown or malformed parameters return 400 instead of being ignored; a named application outside the caller's application scope returns 403.
  `get_attacker_view` accepts the same keys in its input object and refuses unknown keys or wrong value types.
- Response: `{minutes,filters,at,from,complete,incomplete_reasons,limits,groups,groups_omitted,addresses_considered}`.
  `at` is the database time the query read and `from` is `at` minus the window.
- Grouping signs come only from stored metadata: the keyed connection fingerprint where client TLS fingerprinting is enabled (only its HMAC is stored), the matched rule ids, the ordered path-class sequence, request timing buckets and the stored browser-string bot signals (`automation_user_agent`, `headless_user_agent`, `empty_user_agent`).
  Browser strings themselves are not stored in PostgreSQL, so the view never reads or returns one.
  One shared sign alone never forms a group: members share either the connection fingerprint or the matched rule set, plus at least one independent sign.
- Each entry in `groups` has `got_through` (requests the application answered, meaning `response_source` `upstream` and not blocked), `blocked`, `observed`, `requests`, `addresses` (up to fifty, busiest first, with `addresses_omitted` and `address_count`), `applications` (id and current name, with `applications_omitted`), `first_seen`, `last_seen` and `tried` (`rules` up to eight, `paths` up to eight, `methods` up to eight).
  It also carries `signs` (shared sign codes: `fingerprint`, `rules`, `paths`, `timing`, `browser_signal`), `confidence` (`high`, `medium` or `low`), `confidence_text` and a one-sentence `why`.
  Groups are ordered by `got_through`, then `blocked`, then address count, and at most ten groups are returned; `groups_omitted` counts the rest.
- Limits: at most 50,000 access rows read, 5,000 distinct addresses tracked in memory, and five seconds for the read.
  `limits` reports `rows_scanned`, `row_limit`, `address_limit`, `group_limit`, `address_list_limit` and `time_limit_ms`.
  When the row, address or group limit cuts the answer, or the time limit is reached, `complete` is false and `incomplete_reasons` names the cause (`row_limit`, `address_limit`, `group_limit` or `time_limit`); a timed-out read still answers 200 with an empty group list and the reason instead of waiting.
- The view only shows groups. It does not create blocks, rules or temporary blocks and it does not change forwarding.
  A recorded group is a lead from metadata, not proof that every member is malicious; open individual requests with `GET /access-logs` or `get_request_details` and check ordinary traffic before any response.
