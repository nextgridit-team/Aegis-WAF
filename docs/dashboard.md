# Traffic dashboard and application protection

The dashboard is the default signed-in landing page. Select **All applications** or a proxy host, and a 5-, 15-, or 60-minute window. It shows request rates, open connections, in-flight requests, completed requests, unique clients, HTTP response statuses, blocks, bot/flood signals, a traffic chart, country origins and recent requests. Data refreshes every four seconds; access logs normally flush within a second. Statistics use metadata logs independently of opt-in request-content capture.

Request rate (HTTP QPS/RPS) means completed requests over the trailing ten seconds divided by ten. Chart buckets also cover ten seconds. Connections count actual sockets on the public HTTP/HTTPS listeners, including idle keep-alive and upgraded WebSockets. Management traffic is excluded. Each socket is attributed to applications it has served until it closes. An HTTP/2 socket may serve multiple hostnames, so application counts cannot be summed to obtain a global total. In-flight requests are measured separately.

Every replica publishes a small PostgreSQL heartbeat once per second. The dashboard aggregates replicas reporting within ten seconds; a failed replica can remain visible during that interval. Access logs are best effort, so statistics can undercount during queue saturation or database outages. The dashboard warns when reporting replicas have dropped logs since starting. No synthetic traffic is added to product statistics; live-map animations represent recorded requests, and unavailable locations stay explicit.

## Application protection overview

The dashboard shows protection totals for Protected, Watching, Partly protected, Not protected and Off, and lists each application's server-computed protection state. The panel sits directly below the top traffic figures and lists applications that need work first (Not protected, Partly protected, Watching), at most eight, with a link to all applications; the totals always count every application in the caller's scope. Each total links to Applications filtered to that state, and the same totals and per-application states are available from `GET /api/dashboard` as `protection_totals` and `application_statuses`, using the same read scope as the rest of the dashboard and `list_applications`. See [application protection](applications.md#understand-protection) for the state definitions, reasons, per-scope details and one-click fixes. Certificate and upstream problems stay in separate badges and never alter the protection total.

![Dashboard protection totals and application states using synthetic fixture data](screenshots/protection-status/dashboard-all-states-1440-light.png)

[820px](screenshots/protection-status/dashboard-all-states-820-light.png) · [390px](screenshots/protection-status/dashboard-all-states-390-light.png)

## Country map

Choose **Enable map locations**, review the DB-IP Lite CC BY 4.0 license, and download the current country database. This is an outbound database download; no visitor IP is sent to a geolocation service. PostgreSQL stores the database, each replica caches it in memory, and configuration version refresh distributes updates. Existing cached data survives database unavailability. A failed download preserves the previous database. Use **Update database** periodically for a new monthly release.

Geolocation is an approximate country estimate, not a precise visitor location. Countries are shaded by request count and have hover tooltips. Private networks and missing records appear under Unknown / private network unless an IP object is explicitly marked Local network and a public location reference is configured in Address objects. Assigned local locations are display metadata; request details retain the actual client IP and observed country. Geo-blocking still uses the actual client IP. See [local network location](address-objects.md#local-network-location). Only new requests gain location metadata after installation; older records remain unknown. DB-IP attribution links remain visible and Natural Earth boundaries are public domain.

## HTTP flood protection

Set **Application protection** while creating/editing a proxy host, or open the dashboard’s **Protection settings**, select the application, and choose Off, Observe or Block. Routing and protection submitted together are validated and saved in one database transaction. Default is Off. Observe flags exceeded limits but allows requests; Block rejects exceeded limits with HTTP 429 and `Retry-After: 1`. Independent token buckets enforce a per-client rate/burst and an aggregate application rate/burst. Local-mode limits are **per replica**: additional replicas increase aggregate capacity. Optional **System → Rate-limit state** Redis/Dragonfly counters share budgets across replicas. No per-request PostgreSQL lookup is required. Bounded in-memory budgets continue during database outages, expire idle client buckets after at least five minutes and their full refill interval, and reset on process restart. At the 100,000-budget capacity, first-time clients are **admitted unmetered** and tagged with the `flood_capacity_exceeded` access-log signal rather than denied; existing clients keep their budgets. Enforcement uses the same Observe/Block choice.

These controls protect HTTP application throughput; they do not provide network-layer volumetric DDoS protection. Existing server header/read/idle timeouts still apply. ACME challenge requests bypass application protection.

## Bot signals

Bot mode independently offers Off, Observe and Block. Without CAPTCHA enabled, scanner/headless User-Agent signals retain the basic observe/block behavior. Missing User-Agent detection is optional.

Enable **Challenge suspected bots with self-hosted CAPTCHA** in the policy or unassigned application settings for selective verification. Suspicion scores combine declared automation, header/path signals and frequency. Website hosts use the browser challenge; API/SSE hosts instead return JSON denials in Block mode and omit browser-header mismatch scoring. Below-threshold requests receive no challenge. Observe records would-challenge decisions; Block asks suspicious clients to solve a local image/audio challenge. A successful solve grants expiring application/client-bound clearance from repeat challenges, while CIDR/Geo, flood limits and signatures still apply.

Headers can be spoofed and bots can solve CAPTCHA. This does not provide verified-bot identity, behavioral learning or network-layer DDoS protection. Start in Observe and tune for legitimate clients. See [scores, API clients, clearance and database-failure behavior](bot-protection.md).

## Client identity behind proxies

By default the transport peer is the client. List explicit trusted proxy CIDRs per application only for proxies you control that sanitize `X-Forwarded-For`. Aegis walks that header from the transport peer towards the client and stops at the first untrusted hop. Direct untrusted requests cannot spoof their identity using forwarding headers. Choose X-Forwarded-For, X-Real-IP or CF-Connecting-IP as the incoming client-IP source. Single-address headers are accepted only from trusted proxies and must contain one valid address. Missing/malformed/oversized trusted-proxy identities fall back to the transport peer for logging/limits and cannot claim CIDR exemptions. Trust-all CIDRs are rejected. IPv4 and IPv6 are supported.

The resolved IP is used consistently for rate limits, rule `client_ip`, metadata logs, captured client identity and country lookup. Using Cloudflare for DNS certificate verification does not by itself mean application traffic is proxied through Cloudflare. Keep trusted proxies empty for direct connections.

## Component exemptions

The application create/edit form and dashboard protection editor provide separate HTTP flood and Anti-bot exemption IP/CIDR lists. A flood exemption bypasses both client and application budgets and does not consume them; bot detection and declarative rules remain active. Bot exemptions leave flood protection and rules active. Every request remains counted/logged, with explicit exemption metadata and dashboard/Activity labels. Lists start empty and must be configured explicitly. See [header and CIDR controls](headers-and-cidrs.md).

## API

- `GET /api/dashboard?site_id=<optional>&minutes=5|15|60`
- `GET /api/protection-settings`
- `PUT /api/protection-settings/{site_id}`
- `POST /api/geolocation/update` with `{"accept_license":true}`

All require an administrator session; writes also require CSRF protection. Protection changes are stored and audited transactionally and reach replicas through normal version-based refresh. Public traffic continues using the last valid snapshot during database outages; management requests report failures.

## System performance

The dashboard shows CPU percentage and RAM bytes across active gateway replicas, with an expandable per-replica table and configured memory limits. Measurements are global even when traffic is filtered by application. CPU uses changes in consumed CPU time normalized to available cores and the container CPU quota. On Linux cgroup v2, RAM includes memory charged to the container; process resident memory is the fallback. PostgreSQL and other host services are excluded. Sampling runs in the background with existing telemetry and requires no additional containers, host mounts or privileges.

Samples use the one-second telemetry heartbeat; the dashboard refreshes every four seconds. Replica heartbeats expire after ten seconds. Unavailable or initial CPU samples display Unavailable rather than a fabricated zero. This is live telemetry, not a historical resource monitoring service. [Linux cgroup v2 reference](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html).

## Response status and address names

Response status now groups the selected traffic by proxy host, response source and HTTP code. Columns label the request count and percentage of all completed requests in the current application/time range. Up to 100 most frequent groups appear; percentages may therefore sum to less than 100 when more groups exist. Proxy-host names and configured hostnames are current configuration, not reconstructed historical request hosts. Deleted hosts retain their IDs and counts.

New request logs record `response_source`: `upstream`, `waf`, `redirect`, or `gateway_error`. An upstream 403/502 remains an upstream response; gateway-generated errors are identified separately. Older records without provenance show Not recorded unless a recorded block explicitly establishes a WAF response. Sources also appear in individual request details.

Client displays in Dashboard, Activity, regional requests and request details use the most specific currently matching IP object (individual address before a wider CIDR), with up to eight equally specific object names. The original IP remains visible. Names are resolved on management reads, so renames appear without rewriting logs or adding any query to forwarding. A matching object is a display label, not an allowlist or trust decision.

## Live traffic map

Use the **Live traffic map** button beside the Dashboard title (the traffic chart also links to it). It has no separate sidebar entry. The page polls the recorded event tail once per second, animating allowed requests green and recorded WAF blocks red, with an auto-following request log, application filter, pause/resume and request details. The gateway and request animations use approximate regional coordinates from the local City database when available, with a country-area fallback. Configure the Gateway public IP under Address objects to locate Aegis and marked local objects. Unlocated source markers appear only when the feed contains unknown traffic. These are approximate locations, not precise visitor coordinates. Unknown traffic is not assigned a fabricated geographic origin.

The feed shows completed requests after asynchronous logging, usually 1–2 seconds later; active long streams appear upon completion. It reads up to 200 records from the last minute per refresh, deduplicates recent IDs, retains 200 visible log rows and caps simultaneous animations at 30. This is a best-effort visualization, not an exhaustive event-delivery protocol or a TCP connection counter. Activity retains the database records. Pause affects only the view. Reduced-motion preferences disable map animations and initially disable auto-follow; users can control auto-follow explicitly.

<a id="local-traffic-flow"></a>

### Live traffic flow

Below the live world map, **Live traffic flow** shows what is reaching your applications and what Aegis is stopping. It matches the owner's mockup of 2026-12-24: a summary strip, a controls row, a diagram with Internet above Aegis and LAN to its left, a stop sign below Aegis, and the applications as rows to the right.

- **Summary**: four figures — requests per minute with the allowed count, blocked per minute with "usually about N", applications to check (rows that are neither Normal nor Disabled) with the number under attack, and the last update time with "Live" or "Paused, not live" in the warning colour. If the data cannot be read it says so there and the panel is marked not current.
- **Internet** and **LAN** show their requests of the last minute and, only when above zero, the blocked requests. Both are buttons: selecting one shows only its traffic in all rows, lines and the share in the shield; a second click or **Show all** ends it. **Show all** appears only while a selection is active.
- **Aegis** shows the share of blocked requests ("8% of traffic blocked", "92% of Wiki traffic blocked", "<1%"). It is not a button. Blocked requests leave Aegis on a red line of their own to the stop sign with the number and "stopped here"; they never move towards an application. The red line is as thick as the blocked requests it carries.
- **Applications** are rows: a tile with the first letter, the name, the status with icon and text, the trend of blocked requests in the last 30 minutes, allowed and blocked counts, and the chevron. Opening a row selects the application: its path is highlighted and other Normal rows step back; rows that need attention keep their full strength. In the open row the larger trend chart shows the usual value as a dashed line ("Dashed: usual, about N", or "not known yet" with less than an hour of history for that application) and the link that opens the application, aligned with the chart and underlined (none for a wildcard host). The usual value is the median of blocked internet requests, so a LAN-selected row draws the LAN trend without it. The attack details, addresses and blocked-request list follow in issue #528; the open row leaves room for them.
- **Status** compares blocked requests from the internet in the last minute with what is usual for that application, and the server decides and sends it: Under attack (at least 20 and more than 6 times usual, red tinted row), Above usual (at least 10 and more than 2 times usual, amber), Blocked from LAN (none of the above and at least one blocked LAN request, violet), Normal, or Disabled. **Usual** is the median of blocked requests per minute over the last 24 hours without the last 30 minutes, counted per application; with less than one hour of history for that application it counts as 0 and reads "not known yet". A status gets worse at once and better only after 15 seconds so that it does not flicker. If every client shares one private address a hint explains that a proxy or container network probably hides the real clients and links to the trusted proxies topic; Blocked from LAN is not flagged then.
- **Lines** are neutral and get thicker with the requests of the last minute on one logarithmic scale: `0.9 * log2(1 + n)`, clamped to 1.5–12 px, 1 px without requests. A line to an application counts only allowed requests; the shared trunk is as thick as its thickest branch. Lines are accent-coloured for the selected path and step back otherwise.
- **Moving dots** shows a sample of traffic: allowed dots travel from their source through Aegis to their application; a blocked dot stops at Aegis and continues only on the red line to the stop sign. The switch is remembered in the browser; with reduced motion nothing moves and the figures tell the whole story.
- **Pause updates** freezes figures, rows, dots and the request log until resumed.
- **Order**: status first as in the status table, then name. Rows move only when a status changes, and never while a row is open, has the focus or is under the pointer, or while updates are paused. An update never closes a row, moves the focus or swallows a click. Search and pages appear only for long lists (twelve rows wide, six narrow).
- Selecting an application also filters the world map and the request log, as before. The panel is called **Live traffic flow**; text is at least 13 px with 4.5:1 contrast in both themes, and icons are hidden from screen readers while status and numbers are text. "How to read this" starts closed and explains line thickness, that dots are a sample, that status is compared with what is usual, and that blocks from the LAN are always flagged.

Live coordinates are read from each replica’s cached City database on the management path, matching the event’s recorded country. Local-assigned events use the recorded reference IP; other events use the actual client IP. There are no external lookups per client and no additional forwarding work. Existing log locations are unchanged; coordinates describe the currently installed dataset.

### Hide LAN traffic

**Hide LAN traffic** is one switch for the whole Live traffic page, with one meaning everywhere: the LAN of the panel. It covers the flow panel, the world map and the request log on that page, and its stored browser preference is shared with **Hide LAN traffic on maps** on Dashboard. The LAN classification is the same as the panel's: a private, loopback or link-local resolved client address after configured trusted proxies, or a network marked Local network. Before this change the preference only covered networks marked Local network and could still let other private addresses through. On Dashboard the filter applies to the world map, origin list and regional drill-down; overview totals, connection counters and the main recent-requests table still include all traffic. Aegis and configured routes remain visible. Activity and stored logs retain every recorded request; protections are unchanged.

The filter uses the recorded client address and Local network classification, not text guessed in the browser. Records made before enabling Local network are not retrospectively reclassified. The default shows all traffic. Filtering happens before the live feed limit and before the last-minute totals so local traffic does not crowd out external events. With Hide LAN traffic on, the LAN source reads **Hidden**, its line is dashed and rows, the shield and the stop sign show only internet traffic; rows are never flagged "Blocked from LAN" while hidden.

See [shared counter configuration and failure handling](shared-rate-state.md) before scaling flood or bot-frequency enforcement.

## System settings and standard monitoring

**System → Rate-limit state** selects local memory or optional shared Redis/Dragonfly counters. The policy still defines rates, bursts and exemptions. The connection test checks draft settings without activating them. **System → Configuration backup** downloads a secret-free configuration bundle and restores one after **Check bundle**; its result lists each application left disabled with missing security dependencies and how to restore them. The application page shows the same recovery checklist and the audited waiver action. **System → Prometheus metrics** links to authenticated management `/metrics`; scrape every replica for cluster totals. See [counter failure behavior](shared-rate-state.md) and [metric meanings](observability.md).

Geo enforcement belongs to **Policies → Edit → CIDR access and Geo blocking**, not the map's display settings. That section is collapsed initially. Set Geo mode, country-list behavior, country codes and unknown-location behavior, then save the policy assigned to the application. [Geo setup](geolocation.md#apply-geo-blocking-to-an-application).
