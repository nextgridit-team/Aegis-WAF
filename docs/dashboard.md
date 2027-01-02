# Traffic dashboard and application protection

The dashboard is the default signed-in landing page. It answers whether anything needs attention first, then shows a tightened figure row, traffic, where traffic comes from, protection and response summaries, and recent requests. Select **All applications** or an application, and a 5-, 15-, or 60-minute window. Data refreshes every four seconds; access logs normally flush within a second. Statistics use metadata logs independently of opt-in request-content capture.

## Health verdict and layout

The first panel on the dashboard is the gateway health verdict, computed from facts the dashboard already reads: reporting replicas, dropped access logs, protection totals, blocked share (25% or more of at least 20 requests) and the certificate assigned to each application. A **Needs attention** verdict lists any danger item (no replica reporting, dropped logs, applications not protected, expired or unavailable certificates); **Degraded** lists warning items (applications watching only, partly protected, no TLS certificate, certificates expiring within 14 days, or a high blocked share); otherwise the verdict is **Healthy**. Each listed item links to the page that resolves it. The same status component, colours and icons apply in light and dark themes.

While no application exists the dashboard shows no verdict, figures or panels. It shows one next step instead: **Add your first application**, with the main **Add application** button and the same three steps as the Applications page (prepare TLS, connect the application, verify and tune). The application and time controls stay hidden until an application exists.

Six figures follow in one row at desktop width, with blocked requests and flagged requests tinted danger and warning so they do not read like healthy counts. Traffic over time shares a row with response status; System performance is beside protection status and bot/flood signals; the country map and traffic origins share a row. Protection status, response status and bot/flood signals never take a full-width card each. Recent requests shows the eight newest rows, separating client identity from the policy and detection match summary, with a link to the full request list in Activity. When no application is selected, Cost of protection is a short hint rather than a card; selecting one application shows the per-endpoint timing panel. The page fits in about two screens at 1440×900.

Request rate (HTTP QPS/RPS) means completed requests over the trailing ten seconds divided by ten. Chart buckets also cover ten seconds. Connections count actual sockets on the public HTTP/HTTPS listeners, including idle keep-alive and upgraded WebSockets. Management traffic is excluded. Each socket is attributed to applications it has served until it closes. An HTTP/2 socket may serve multiple hostnames, so application counts cannot be summed to obtain a global total. In-flight requests are measured separately.

Every replica publishes a small PostgreSQL heartbeat once per second. The dashboard aggregates replicas reporting within ten seconds; a failed replica can remain visible during that interval. Access logs are best effort, so statistics can undercount during queue saturation or database outages. The dashboard warns when reporting replicas have dropped logs since starting. No synthetic traffic is added to product statistics; map animations on the Live page represent recorded requests, and unavailable locations stay explicit.

## Application protection overview

The dashboard shows protection totals for Protected, Watching, Partly protected, Not protected and Off, and lists each application's server-computed protection state. The panel shares a row with system performance and bot/flood signals at desktop width and lists applications that need work first (Not protected, Partly protected, Watching), at most eight, with a link to all applications; the totals always count every application in the caller's scope. When any application is watching only, a warning notice at the top of the dashboard and of the Applications list names it and says plainly that attacks are recorded but not blocked yet, with a **Start blocking** button for each such application. Each total links to Applications filtered to that state, and the same totals and per-application states are available from `GET /api/dashboard` as `protection_totals` and `application_statuses`, using the same read scope as the rest of the dashboard and `list_applications`. See [application protection](applications.md#understand-protection) for the state definitions, reasons, per-scope details and one-click fixes. Certificate and upstream problems stay in separate badges and never alter the protection total.

![Dashboard protection totals and application states using synthetic fixture data](screenshots/protection-status/dashboard-all-states-1440-light.png)

[820px](screenshots/protection-status/dashboard-all-states-820-light.png) · [390px](screenshots/protection-status/dashboard-all-states-390-light.png)

## Country map

Choose **Enable map locations**, review the DB-IP Lite CC BY 4.0 license, and download the current country database. This is an outbound database download; no visitor IP is sent to a geolocation service. PostgreSQL stores the database, each replica caches it in memory, and configuration version refresh distributes updates. Existing cached data survives database unavailability. A failed download preserves the previous database. Use **Update database** periodically for a new monthly release.

Geolocation is an approximate country estimate, not a precise visitor location. Countries are shaded by request count and have hover tooltips. Private networks and missing records appear under Unknown / private network unless an IP object is explicitly marked Local network and a public location reference is configured in Address objects. Assigned local locations are display metadata; request details retain the actual client IP and observed country. Geo-blocking still uses the actual client IP. See [local network location](address-objects.md#local-network-location). Only new requests gain location metadata after installation; older records remain unknown. DB-IP attribution links remain visible and Natural Earth boundaries are public domain.

## HTTP flood protection

Set **Application protection** while creating/editing an application, or open the dashboard’s **Protection settings**, select the application, and choose Off, Observe or Block. Routing and protection submitted together are validated and saved in one database transaction. Default is Off. Observe flags exceeded limits but allows requests; Block rejects exceeded limits with HTTP 429 and `Retry-After: 1`. Independent token buckets enforce a per-client rate/burst and an aggregate application rate/burst. A client on IPv6 is counted per its /64 prefix, the unit one connection can choose addresses from; IPv4 clients are counted per address. Local-mode limits are **per replica**: additional replicas increase aggregate capacity. Optional **System → Rate-limit state** Redis/Dragonfly counters share budgets across replicas. No per-request PostgreSQL lookup is required. Bounded in-memory budgets continue during database outages, expire idle client buckets after at least five minutes and their full refill interval, and reset on process restart. At the 100,000-budget capacity, first-time clients are **admitted unmetered** and tagged with the `flood_capacity_exceeded` access-log signal rather than denied; existing clients keep their budgets. Enforcement uses the same Observe/Block choice.

These controls protect HTTP application throughput; they do not provide network-layer volumetric DDoS protection. Existing server header/read/idle timeouts still apply. ACME challenge requests bypass application protection.

## Bot signals

Bot mode independently offers Off, Observe and Block. Without CAPTCHA enabled, scanner/headless User-Agent signals retain the basic observe/block behavior. Missing User-Agent detection is optional.

Enable **Challenge suspected bots with self-hosted CAPTCHA** in the policy or unassigned application settings for selective verification. Suspicion scores combine declared automation, header/path signals and frequency. Website hosts use the browser challenge; API/SSE hosts instead return JSON denials in Block mode and omit browser-header mismatch scoring. Below-threshold requests receive no challenge. Observe records would-challenge decisions; Block asks suspicious clients to solve a local image/audio challenge. A successful solve grants expiring application/client-bound clearance from repeat challenges, while CIDR/Geo, flood limits and signatures still apply.

Headers can be spoofed and bots can solve CAPTCHA. This does not provide guaranteed bot exclusion, model inference or network-layer DDoS protection. Known crawler claims can be verified against published ranges through the policy's verified-crawler mode, and optional behavioural signals (session behaviour, learned endpoint sequences and an own-observation bot reputation, off by default) feed the client risk score ([bot protection](bot-protection.md#session-behaviour-endpoint-sequences-and-bot-reputation)). Start in Observe and tune for legitimate clients. See [scores, API clients, clearance and database-failure behavior](bot-protection.md).

## Client identity behind proxies

By default the transport peer is the client. List explicit trusted proxy CIDRs per application only for proxies you control that sanitize `X-Forwarded-For`. Aegis walks that header from the transport peer towards the client and stops at the first untrusted hop. Direct untrusted requests cannot spoof their identity using forwarding headers. Choose X-Forwarded-For, X-Real-IP or CF-Connecting-IP as the incoming client-IP source. Single-address headers are accepted only from trusted proxies and must contain one valid address. Missing/malformed/oversized trusted-proxy identities fall back to the transport peer for logging/limits and cannot claim CIDR exemptions. Trust-all CIDRs are rejected. IPv4 and IPv6 are supported.

The resolved IP is used consistently for rate limits, rule `client_ip`, metadata logs, captured client identity and country lookup. Using Cloudflare for DNS certificate verification does not by itself mean application traffic is proxied through Cloudflare. Keep trusted proxies empty for direct connections.

## Bypass list

The application create/edit form and dashboard protection editor provide the bypass list: separate HTTP flood and Anti-bot exemption IP/CIDR lists. A flood exemption bypasses both client and application budgets and does not consume them; bot detection and declarative rules remain active. Bot exemptions leave flood protection and rules active. Every request remains counted/logged, with explicit exemption metadata and dashboard and Audit & requests labels. Lists start empty and must be configured explicitly. See [header and CIDR controls](headers-and-cidrs.md).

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

Response status now groups the selected traffic by application, response source and HTTP code. Columns label the request count and percentage of all completed requests in the current application/time range. Up to 100 most frequent groups appear; percentages may therefore sum to less than 100 when more groups exist. Application names and configured hostnames are current configuration, not reconstructed historical request hosts. Deleted applications retain their IDs and counts.

New request logs record `response_source`: `upstream`, `waf`, `redirect`, or `gateway_error`. An upstream 403/502 remains an upstream response; gateway-generated errors are identified separately. Older records without provenance show Not recorded unless a recorded block explicitly establishes a WAF response. Sources also appear in individual request details. Request lists use the shared [status meanings](design.md#status-meanings): an allowed request whose upstream returned 5xx is marked Upstream error rather than Allowed, and one let in although a policy in Observe would have blocked it is marked Watched only.

Client displays in Dashboard, Audit & requests, regional requests and request details use the most specific currently matching IP object (individual address before a wider CIDR), with up to eight equally specific object names. The original IP remains visible. Names are resolved on management reads, so renames appear without rewriting logs or adding any query to forwarding. A matching object is a display label, not an allowlist or trust decision.

## Live page

Use the **Live traffic** button beside the Dashboard title (the traffic chart also links to it). It has no separate sidebar entry. The page answers, in order: is everything all right, where traffic comes from, what it reaches and what exactly happened. Every figure, status, label and advice comes from the shared live traffic summary in the [management API](management-api/08-dashboards.md).

**Addresses that belong together** groups addresses that behave alike and puts what got through to the application first, with the shared signs and confidence beside them; the same answer is at `GET /api/attackers` and as `get_attacker_view`. See [attacker view](attacker-view.md).

![Live page in Simple view with status first, the world map, what traffic reaches, the trend, ranked lists and the request log](screenshots/live-page/live-page-simple-1440-light.png)

![Live page in Analyst view with copy summary, the rules that fired and the full request table](screenshots/live-page/live-page-analyst-1440-light.png)

![Live page in Simple view at 390 px, with the status, incidents and figures stacked above the map and log](screenshots/live-page/live-page-390-light.png)

The captures above show the same page in **Simple**, in **Analyst** and on a phone, using synthetic data ([screenshot provenance](screenshots/README.md#live-page--2026-12-26)).

- **Status first.** A plain sentence says whether traffic is quiet, more than normal or under attack, what it means, whether anything from the same addresses got in, and what to do. Each incident is a button that filters the page to it. Four figures follow: requests and blocked in the last minute, requests from the internet versus your network, and applications to check. Status is text and shape, never colour alone, and is announced only when it changes.
- **One filter for everything.** The search field finds an application, country, address, kind or rule. Selecting a country, your network, an application, an address, a kind, a rule or a result filters the map, applications, trend chart, ranked lists and request log together. Active filters show as removable chips; Clear all removes them, Escape clears them and `/` focuses the search field.
- **Where traffic comes from.** The world map uses the Natural Earth projection of the bundled Natural Earth shapes without Antarctica. Countries are shaded by requests and carry circles sized by requests with the blocked share as a ring; lines connect each source to Aegis. Moving dots are a sample of recent requests: blocked ones break at Aegis, allowed ones continue to their application on the right. The source of an attack is marked and named. Your network is a separate violet circle beside Aegis. Zoom in, zoom out, drag when zoomed and Fit to traffic are available; every country is also reachable from the keyboard through the lists. On a wide screen the map panel takes the map's own height for its width instead of stretching beside a longer applications list.
- **What it reaches.** Applications appear as rows with status, 30-minute request trend, let-in and blocked counts. Rows that need attention come first, idle applications fold away, and requests that matched no application appear as a row of their own. Let-in counts include requests that were watched only. The applications-to-check figure counts the same rows.
- **Trend.** Allowed requests sit above the line and blocked requests below, in half-minute steps for the selected 1, 5 or 30 minute window.
- **Who and what.** Ranked lists show where traffic came from, what was tried and the stopped addresses; Analyst adds the rules that fired. Networks stay hidden until a network database exists. Where-from rows are ordered by the number each row shows, with unknown places and your network after them. Selecting any line filters everything, and lists longer than six rows open on request so every entry is reachable from the keyboard.
- **Live request log.** Newest first, up to 200 requests from the last minute, with All, Blocked and Allowed. Simple shows a plain sentence per request; Analyst shows the full table with the result, application, client, location, path class, response and rules. On a phone the Analyst table restacks each row into labelled fields instead of clipping columns. An open row stays open across updates and links to the retained request details. Updates hold still while someone is reading, and Show more grows the list. The log records a bounded path class and never a query string. CSV copy neutralises text a spreadsheet could read as a formula.
- **Simple and Analyst.** Two views of the same data; the browser remembers the choice. Analyst adds the full table, rules, copying the summary and copying rows as CSV.
- **Pause and Wall view.** Pause freezes the figures, map, applications, chart and log and shows how many requests are waiting. Wall view fills the screen with status, map, applications and chart; Escape leaves it.
- **Observed traffic** is amber and called watched only: Aegis let it in although a policy in Observe would have blocked it.
- **Bounds and motion.** Moving dots are capped and labelled as a sample; figures and lists count every recorded request of the window. Reduced motion stops all movement. Text is at least 13 px with 4.5:1 contrast. Updates never close a row, move the focus, swallow a click or reset zoom, search or scroll position.
- **Locations** are approximate and come from the local City database when installed; configure the Gateway public IP under Address objects to locate Aegis and marked local objects. When no location database is installed or the gateway location is unknown, unlocated traffic stays explicit in the lists and map labels.

### Hide LAN traffic

**Hide LAN traffic on maps** on Dashboard filters the dashboard map, origin list and regional drill-down with the same LAN classification as the Live page: a private, loopback or link-local resolved client address after configured trusted proxies, or a network marked Local network. Overview totals, connection counters and the main recent-requests table still include all traffic. On the Live page, select **Your network** or any country to filter everything; Aegis and configured routes remain visible. Audit & requests and stored logs retain every recorded request; protections are unchanged.

The filter uses the recorded client address and Local network classification, not text guessed in the browser. Records made before enabling Local network are not retrospectively reclassified. The default shows all traffic.

See [shared counter configuration and failure handling](shared-rate-state.md) before scaling flood or bot-frequency enforcement.

## System settings and standard monitoring

The System page groups settings into clear panels: **Logs & retention** (retention fields and a compact eight-item logging status grid with a refresh action), **Rate-limit state**, **Configuration backup**, **Prometheus metrics** and a short deployment note. **System → Rate-limit state** selects local memory or optional shared Redis/Dragonfly counters. The policy still defines rates, bursts and exemptions. The connection test checks draft settings without activating them. **System → Configuration backup** downloads a secret-free configuration bundle and restores one after **Check bundle**; its result lists each application left disabled with missing security dependencies and how to restore them. The application page shows the same recovery checklist and the audited waiver action. **System → Prometheus metrics** links to authenticated management `/metrics`; scrape every replica for cluster totals. See [counter failure behavior](shared-rate-state.md) and [metric meanings](observability.md).

Geo enforcement belongs to **Policies → Edit → CIDR access and Geo blocking**, not the map's display settings. That section is collapsed initially. Set Geo mode, country-list behavior, country codes and unknown-location behavior, then save the policy assigned to the application. [Geo setup](geolocation.md#apply-geo-blocking-to-an-application).
