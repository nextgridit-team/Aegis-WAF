## Live traffic summary

`GET /live-traffic/summary` (MCP tool `get_attack_summary`, required scope `evidence`) is the one shared, bounded read for the management API and MCP.
The server counts, classifies and concludes; the API and MCP clients read the answer as it is.
The Live page reads this summary for every figure, status, label and advice and keeps `GET /live-traffic` for its bounded request log and moving dots.
The same filters select the same recorded requests here, in `GET /live-traffic` and in `GET /access-logs`.

Query parameters:

- `minutes`: the window, one of `1`, `5`, `15`, `30` or `60`; default `5`.
- `site_id`: one application id; `0` selects the requests that matched no application.
- `country`: a two-letter country code.
- `source`: `lan` or `internet`, using the same LAN classification as `source_network`.
- `exclude_local=true`: leave out LAN traffic; the same as `source=internet` and conflicts with `source=lan`.
- `client_ip`: one exact address or CIDR.
- `kind`: a block kind code from the list below.
- `rule_id`: one managed or custom rule id that fired.
- `result`: `allowed`, `blocked` or `observed`.
- `q`: text search over the application name, host, method, path class, address, country code or name, kind code or name, rule ids and result.
- `parts`: comma-separated parts to expand beyond the default answer: `incidents`, `applications`, `sources`, `top`, `groups`.

Unknown parameters and malformed values are refused with 400.
A caller whose authority covers only some applications sees only those applications in every part, including totals, sources, addresses and incidents, and never the no-matching-application entry; a named `site_id` outside that scope, `0` included, is refused.

The response parts:

- `minutes` echoes the window; `filters` echoes the filters that were set (`site_id`, `country`, `source`, `client_ip`, `kind`, `rule_id`, `result`, `q`).
- `status`: `state` (`quiet`, `raised` or `attack`), the stable reason `code` (`quiet`, `above_usual`, `blocked_from_lan` or `under_attack`), a plain `headline` and `message`, `got_through` from the main incident's addresses, and `advice` (`code`, optional `reason`, `text`, and the `operation` that would carry it out).
  A local device refused by a country rule carries the private-address advice: `code` `allow_local_network`, `reason` `private_address_country_block` and the shared remedy text. A refusal decided on an unreliable client identity keeps the code, reason and cause text but omits the `operation`, because allow entries cannot apply to that identity.
  A quiet window where requests were blocked stays `state: "quiet"` and `code: "quiet"`, while `message` names the blocked attack attempts, how many addresses they came from and how many other requests from those addresses were answered; the answered count includes allowed and watched-only requests, with the watched-only count in parentheses when some were watched, and "Nothing unusual" appears only when no request was blocked in the window.
  Conclusions use only codes, configured application names, country names and counts; host, path and client text never appear in them.
- `incidents`: `items` and `omitted`.
  Each item has `kind` (code), `kind_name`, `level` (`attack` or `raised`), `lan`, `count` (blocks in the window), `per_minute` (blocks in the last minute), `applications` (up to three, with `applications_omitted`) and `sources` (up to two, with `sources_omitted`), `main_address` (`address`, `names`, `lan`, `blocked`), `first_seen`, `last_seen`, `got_through` and `got_through_observed` (not-blocked requests in the window from the same addresses), and `advice`.
- `totals`: `requests`, `allowed`, `blocked`, `observed` for the whole filtered window, split into `internet` and `lan` with the same four counts.
  `observed` counts requests the gateway let through although a policy in Observe would have blocked them: the network access `would_block` decision, an observing managed signature set with matched rule ids, an observing custom rule, and the recorded method and bot observe signals.
- `applications`: `items`, `omitted`, `idle` (applications with no matching requests, as `site_id` and `name`, with `idle_omitted`).
  Each item has `site_id`, `name`, `status` (the application's traffic status: `under_attack`, `above_usual`, `blocked_from_lan`, `normal` or `disabled`), `usual`, the four counts for the window, their `internet` and `lan` split, and the 30-minute `trend_blocked`, `trend_lan_blocked` and `trend_requests` (30 numbers, oldest first; `trend_requests` counts every recorded request of its minute, so it never falls below `trend_blocked`).
  Applications that need attention come first.
  Requests that matched no application appear once as `site_id: 0` with `name` `"No matching application"` for unscoped callers.
- `sources`: `gateway` (`public_ip`, `country`, `region`, optional `map_point`), `countries` (each `country`, `name`, `allowed`, `blocked`, `observed` and optional `map_point` from cached City data), `omitted`, `lan` and `unknown` counts.
  A country's `map_point` comes from cached City data for its busiest recorded address and is omitted without one.
- `timeline`: `step_seconds` (30), `from`, `to`, and `allowed`, `blocked` and `observed` arrays in half-minute steps over the window, oldest first.
- `top`: `kinds` (`kind`, `name`, `blocked`, `observed`, with `kinds_omitted`), `stopped_addresses` (`address`, `names`, `lan`, `blocked`, `observed`, with `stopped_addresses_omitted`), `rules` (`rule_id`, `blocked`, `observed`, with `rules_omitted`) and `countries` (with `countries_omitted`).
- `groups`: `items`, `omitted` and `allowed_from_blocked_peers` (not-blocked requests in the window from an address that also had a blocked request and that matched no rule).
  Each item groups blocked requests by `rule_set` (the sorted matched rule ids as one comma-joined text, also listed as `rule_ids`) and `kind` (`kind_name`), with `blocked`, `clients` (distinct addresses), up to three `top_clients` (`address`, `names`, `lan`, `blocked`), `top_paths` (`path_class`, `blocked`), `applications` (`site_id`, `name`, `blocked`), `first_seen`, `last_seen`, `shape` (`single_client`, `many_clients` or `multiple_clients`), `false_positive` and `advice`.
  A group with at least two clients, at least four blocks and no client holding half the blocks has `shape: "many_clients"`, `false_positive: true` and the `review_false_positive` advice; blocks concentrated on one client are the attack shape.
- `private_refusals`: present when a local client address was refused by a country rule in the window (see [private-address refusals](36-private-country-refusals.md)).
  `items` holds up to three notices ordered by refused requests, with `omitted` counting the rest.
  Each notice is `{network, name?, site_id, site_name?, count, first_seen, last_seen, reason, remedy}`: `network` is the most specific address object covering the refused address or the address's own host prefix, `name` its object name when one covers it, and `count` the refused requests of the window on that application.
  `reason` is `private_address_country_block`, and `remedy` is `{code, text, operation?, allow_scope?, policies?, addable?}` with `code` `allow_local_network` and the same sentence the request explanation carries.
  `policies` lists each policy's `id`, `revision` and `name` a confirmed `POST /api/policies/allow-private-network` call would change, `allow_scope` says what allow entries do there (`geo` skips only the country rule; `all` bypasses every WAF protection), and `addable` is true only when one call would add the network. For a refusal recorded on an unreliable client identity, `text` names the unusable forwarding chain, `operation` and `policies` are omitted and `addable` is absent.
  A notice whose current configuration no longer refuses the address is dropped, and only a recorded client address — the resolved address the decision used, never an address from an untrusted forwarding header — raises a notice.
- `coverage`: `at` (time of the answer), `from`, `to` (the window covered), `complete` (no access event was lost during the window and the window is inside retention), `lost_events` and `lost_by_cause` (`queue_full`, `database_unavailable`, `crash_recovery`) counted over the window from this replica's loss counters, `retained_hours`, `retention_limited` and `truncated` (true when a capped list was shortened).
  A default answer stays within 8 KB and reports what it left out; naming a part in `parts` expands it and lifts the byte budget for that request.
- `shared_private_client`: present when every request of the sampled last-minute view shares one local address, which suppresses the `blocked_from_lan` status, as in `GET /live-traffic`.

Status limits are the limits in this document, compared with the usual value: an internet incident is `raised` at 10 or more blocks a minute and more than twice the usual value, `attack` at 20 or more and more than six times; a LAN incident is `raised` at one or more blocked LAN requests while no shared private client is reported.
An incident is one block kind from the server-side list below.
Block kind codes (`kind`): `other`, `temporary_block`, `login_guessing`, `access_rule`, `country`, `client_risk`, `rate_limit`, `bad_bots`, `custom_rule`, `unusual_request_format`, `api_contract`, `scanner_probes`, `file_access`, `command_injection`, `script_injection`, `sql_injection`.
The server concludes; the API, MCP clients and the Live page read every figure, status, label and advice from these fields.

One computation is shared for each second, filter and caller scope, so concurrent readers of the summary (for example open dashboards, API clients and polling agents asking for the same view) share one read of the log; the shared-computation test covers concurrent summary readers including the Live page's poll.
The bounded event tail (`GET /live-traffic`) is not the count source for the summary: summaries count every recorded request of the window, not the newest 200.
`GET /live-traffic` accepts the same filter parameters (`site_id`, `country`, `source`, `exclude_local`, `client_ip`, `kind`, `rule_id`, `result`, `q`) over its last-minute tail and refuses unknown parameters with 400, and `GET /access-logs` accepts `country`, `source`, `kind`, `result` and `q` beside its existing filters; its `rule_id` now matches managed signature rule ids as well as custom rule results.

`GET /live-traffic`, `GET /live-traffic/summary` and `GET /live-traffic/applications/{id}` return request records and client addresses, so their MCP routes require the `evidence` scope; a `read` key keeps aggregates without request records.
This makes the route and the agent access documentation agree.

## Dashboards and live traffic (earlier fields)

- `GET /dashboard` and MCP `get_dashboard`: existing fields are preserved; the response adds `protection_totals` (`protected`, `watching`, `partial`, `unprotected`, `off`) and `application_statuses` (`site_id`, `name`, `protection_status`) scoped to applications the caller may read.
  MCP `list_applications` returns each application's server-computed `protection_status` alongside existing fields, including an `untrusted_proxy` notice when the newest traffic sample shows traffic arriving through a few addresses whose client address header is not read as the visitor identity.
  State definitions and per-scope contents are in [application protection](../applications.md#understand-protection).
  Dashboard adds `response_statuses` (up to 100 groups): `site_id`, current `site_name`/`hostnames`, `response_source`, `status`, `requests`.
  The existing aggregate `statuses` remains compatible.
  Access records include stored `response_source` (empty for legacy records) and management-read `client_objects` (up to eight names from the most specific currently matching objects).
  They also carry `observed`: true for a request let in although a policy in Observe would have blocked it (the network access would-block decision, an observing managed signature set with matched rule ids, an observing custom rule, or the recorded method and bot observe signals).
  `observed` appears on `GET /dashboard`, `GET /dashboard/regions`, `GET /access-logs`, `GET /access-logs/{id}` and `GET /live-traffic`; it is the classification the live summary counts and the shared status component draws.
  Original peer IPs remain unchanged. Recent request entries on `GET /dashboard` and `GET /dashboard/regions` include the recorded bounded `path_class` alongside `method`.

`GET /live-traffic?site_id=1` returns up to 200 recorded requests from the last minute with current application names, client-object names, country/region, block decision and response source.
Each event carries `id`, `at`, `site_id`, `site_name`, `method`, `status`, `blocked`, `peer`, `country`, `region_code`, `region_name`, `path_class`, `kind`, `kind_name`, `rule_ids`, `result`, `observed`, `signals`, `rule_results`, `client_objects`, `response_source`, `bot_decision` (the recorded bot verification decision, empty when none), `location_source`, `location_reference_ip` and `source_network` (plus `map_point` when cached City data has it).
`result` is `blocked`, `observed` or `allowed`; `observed` is true for a request let in although a policy in Observe would have blocked it.
`signals` and `rule_results` are the recorded matched signals and custom-rule results the shared request outcome reads, as on the dashboard and access-log records.
`kind` and `kind_name` name the block or observed kind (empty for an allowed request), and `rule_ids` lists the matched rule ids.
Site filter is optional.
Unknown parameters return 400 naming the parameter instead of being ignored.
Requests that matched no application (unknown hostname, SNI/Host mismatch, ACME challenge, configuration unavailable and other pre-application rows) have `site_id: 0` and `site_name: "No matching application"`.
The response includes `events`, `at`, `limit`, `window_seconds` and `refresh_seconds`; the dashboard polls once per second.
This is a bounded best-effort tail, not a lossless stream or active TCP connection feed.
MCP returns the same body through `management_read` on `GET /api/live-traffic`, with the `evidence` scope because the rows carry client addresses.

`GET /live-traffic/applications/{id}?source=lan|internet` returns the last-minute blocked-request breakdown for one application; the endpoint and its MCP operation remain for API and MCP callers.
`source` is optional and limits every figure to LAN or internet traffic.
Unknown parameters return 400 naming the parameter instead of being ignored.
The response carries `site_id`, `at`, `window_seconds`, `blocked`, `stopped` (requests actually refused), `lan_blocked`, `internet_blocked`, `types` (up to three most common block types plus `Other`, summing to `blocked`), `sources` (up to two most common client addresses with current address-object names and LAN state, plus an `other` entry for the remainder) and `recent` (the newest five blocked requests with time, address, method, bounded `path_class` and type).
Block types come from one server-side list covering matched rule families, rate limit, login protection, bot checks, country, access rules, client risk, the API contract and custom rules; unknown reasons map to `Other`.
The response never includes query strings, bodies or cookies, and long recorded text is shortened.
An unknown application returns 404.
MCP exposes the same operation to evidence-scoped keys with the same application boundary and fields.

The live-traffic response includes `gateway_location:{public_ip,country,region,map_point?}` and optional per-event `map_point:{latitude,longitude}`.
Coordinates come from cached City data and must match the recorded country; local-assigned events use their recorded reference IP.
The management-only lookups do not add forwarding work or external client Geo queries.
Pre-application events carry the same stored country, region and local-network fields when location data was loaded at log time; older rows remain without a location and are not backfilled.

Each event carries `source_network`, decided on the server from the recorded resolved client address (after configured trusted proxies) and local classification: `lan` when that address is private (RFC 1918 or IPv6 unique local), loopback or link-local, or when `location_source` is `local_reference` or `local_unlocated`; `internet` for every other address, including a missing or malformed one.
Clients never derive it from address text.

When every event in the returned sample has the same private, loopback or link-local peer address, the response also carries `shared_private_client` with that address; the field is omitted otherwise.
It signals a proxy or container network that replaces client addresses, not a claim that the traffic is local.
While it is present, `application_status` does not flag `blocked_from_lan`.

`application_totals` counts every recorded request of the same last-minute window per application, not only the 200 events: one entry `{site_id, allowed, blocked, internet:{allowed,blocked}, lan:{allowed,blocked}}` for each application with requests.
Requests that matched no application appear once as the separate entry `{site_id: 0, site_name: "No matching application", allowed, blocked, internet, lan}`, never added to a listed application; other entries omit `site_name`.
The totals ignore `site_id`, so selecting an application does not change other applications' numbers, and they follow `exclude_local=true`.
A caller whose authority covers only some applications — a scoped dashboard account or agent key — receives entries for those applications only, in this field and in `application_status`, and does not receive `site_id: 0` or its events.

`application_status` has one entry per application for the application rows and also ignores `site_id`: `{site_id, status, usual, trend_blocked, trend_lan_blocked}`.
The server decides `status` from the last-minute totals: `under_attack` when blocked internet requests are at least 20 and more than 6 times `usual`; `above_usual` when they are at least 10 and more than 2 times `usual`; `blocked_from_lan` when neither applies and at least one LAN request was blocked (never while `shared_private_client` is set); `normal` otherwise; `disabled` for a disabled application.
`usual` is the median of blocked internet requests per minute over the last 24 hours without the last 30 minutes, counting minutes without a row as zero.
It is `null` until that application has one hour of minute history, so a newly created application reports it unknown while older applications have a value, and it counts as 0 for the status until then.
These limits live only on the server.
`trend_blocked` and `trend_lan_blocked` hold 30 numbers of blocked requests per minute, oldest first: the last number is the current last-minute window from the log and the previous 29 come from the minute totals.
LAN values are always raw, so the dashboard subtracts `trend_lan_blocked` while Hide LAN traffic is on.
With `exclude_local=true`, totals and the last trend point exclude LAN traffic and no status is `blocked_from_lan`.

Per-minute totals live in `access_minute_totals` (minute, site_id and allowed/blocked counts per source), kept for 7 days with an additive migration.
One replica at a time fills complete minutes from the durable access log behind a PostgreSQL advisory lock every 20 seconds.
Each application's minutes run from its first recorded activity (its oldest stored minute or its oldest log row) to the newest complete minute, and a minute without requests is stored as a zero row like any other, so a run only reads the log for minutes that have no row yet.
The primary key prevents counting a minute twice, and minutes missed while no replica ran (up to six hours back) are filled in on a later run.
Each second the request reads the last minute from `access_logs` and the trends, medians and history from `access_minute_totals`; the log is never scanned for history.
The last-minute totals are computed at most once per second, and dashboards refreshing within the same second share that one result.

View-only Hide LAN traffic: `GET /live-traffic?exclude_local=true` uses the same LAN classification as `source_network` (private, loopback or link-local resolved client address after trusted proxies, or a network marked Local network) and excludes those recorded requests before the tail limit.
`GET /dashboard?map_exclude_local=true` filters country and origin aggregates with the same classification, and `GET /dashboard/regions?exclude_local=true` filters regional aggregates and recent entries the same way; overview totals remain global for the selected application.
Defaults include LAN traffic; the Live page uses its one filter set (for example `source=lan` or `source=internet`) to show or hide LAN traffic everywhere, and logs and enforcement are unchanged.

- `GET /endpoint-costs?site_id=1&hours=24`: per-endpoint cost-of-protection aggregates over the access log: `{site_id,hours,endpoints:[{path_class,requests,blocked,forwarded,total_p50_ms,total_p95_ms,added_p50_ms,added_p95_ms,top_rules:[{rule_id,group,count}]}]}`, up to 256 endpoints ordered by requests.
  `hours` accepts 1–168 (default 24).
  `added_*` is the total request duration minus the measured upstream service time (the WAF's own response-inspection time is excluded from upstream and therefore counted as WAF-added), over forwarded requests only; requests the gateway answers itself record no upstream time.
  Paths are normalized into bounded classes (numeric segments `{id}`, UUIDs `{uuid}`, long hex `{hash}`; query strings excluded; at most 256 classes per application per replica, overflow folds into `other`).
  Counts and timings only — no payloads, headers or client addresses.
