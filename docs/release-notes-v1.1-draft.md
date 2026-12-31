# Aegis v1.1 release notes (draft)

> **Draft.** These notes are a draft for review. They are not published with a release yet and may change. The [change history](../CHANGELOG.md) remains the complete record.

These notes describe the v1.1 line for an operator upgrading from v1.0. They group the changes by what an operator does with them.

## What is new for an operator

### 1. Protection, detection and security corrections

Guide: [Security model](security.md) · [Detection rules and OWASP CRS](managed-signatures.md) · [Rule catalogues and feeds](rule-feeds.md).

- **Security corrections.** This release carries a series of corrections to request inspection, parsing and rule matching. They can change decisions on requests in both directions. The details are in the published advisories: [Aegis-WAF security advisories](https://github.com/nextgridit-team/Aegis-WAF/security/advisories). Policies that follow the official rule feed receive updated detection rules on the next refresh.
- **The curated Recommended community set is the shipped default.** The **Baseline protection** policy and following policies use the reviewed Recommended set: 42 of the 100 shipped rules. **All available** remains an explicit choice, capped at 100 rules. Retired rules name their successor, and retired rules in following policies are replaced during sync while pinned policies stay unchanged. See [Rule feeds](rule-feeds.md) and [Retirement and selection](rule-feed-retirement.md).
- **Older rule sets are easier to review and switch.** A policy on an older bundled CRS set shows a notice, a preview of the effect on recorded traffic and a one-step switch with rollback. A policy can opt in to watch a newer set beside its current set on live traffic before switching; the measured cost is stated beside the setting. See [Older rule set notice and one-step switch](policies.md#older-rule-set-notice-and-one-step-switch).
- **Rule catalogue and feed visibility.** Catalogue reads accept CVE, technology, pack and updated-since filters and a summary form. Feeds report catalogue published time and revision, and a sync announces added and updated rule IDs.
- **Faster rule checks with unchanged detection.** Managed signatures compile with Coraza's regex literal pre-filter on by default. Detection is unchanged; engine build time and memory rise modestly. Set `managed_signatures.rx_prefilter` to `off` to restore the previous build cost.
- **Applications can carry technology labels.** Technology-scoped catalogue guards check the application's own labels first and fall back to the policy's labels, so one shared policy can protect applications on different stacks. See [Applications](applications.md).

### 2. Policy tools for live incidents and changes

Guide: [Protection policies](policies.md).

- **Emergency rules** attach an existing scoped native rule to one application for 60 seconds to 24 hours, outside the policy's 100-rule budget. An entry can be extended, made permanent or cancelled early, and a warning appears in the alert inbox before it expires. See [Emergency rules](emergency-rules.md).
- **Temporary per-application blocks** apply over any assigned policy, with a required reason and automatic expiry. One call can cover several applications or all applications in scope. See [Temporary per-application blocks](temporary-blocks.md).
- **Automatic canary rollback.** A policy canary whose baseline routes start failing closes as rolled back and restores the prior revision. The canary shadow also compares policy rules.
- **Smaller, safer policy changes.** Named batch edits (up to 20 under one revision and receipt), a policy save answer with affected applications and protection status, scoped exceptions by rule category, and one simulated protection-settings change for several applications. Tighten-only keys may lower flood budgets; refusals carry stable codes and fields.
- **Built-in protection check and suggestions.** `POST /api/protection-check` and `check_protection` test an application against maintained attack and ordinary samples without sending traffic. [Suggestions](suggestions.md) state when an attack is better stopped at a firewall, Cloudflare or a filtering service, and carry a prepared change when Aegis can solve it.
- **Change attribution.** Rules and policies report `created_by`, `updated_by` and revision; audit reads filter by resource, rule or policy; a key can read its own identity.
- **Bulk address import.** `POST /api/address-objects/import` creates up to 1,024 address objects and numbered groups in one transaction, with a dry-run plan and all-or-nothing refusals. See [Address objects and groups](address-objects.md).

### 3. Cloudflare edge protection

Guide: [Cloudflare edge connection](cloudflare-edge.md).

- **Connection page.** Store a separate Cloudflare API token with the required permissions, test it, and select which proxied applications are covered. The token is stored encrypted and never returned by a read API.
- **One blocklist and allowlist at Aegis and Cloudflare's edge.** Aegis enforces the blocklist itself and sends the same entries to one Cloudflare IP list, with an allowlist that wins over a block. Aegis creates and repairs only its own list and rules, and keeps blocking locally when Cloudflare is unreachable.
- **Automatic edge blocks during an attack.** A connection can watch what would be sent or send Block-mode flood, temporary-block and high client-risk refusals to Cloudflare until their end time. Entries are bounded, filtered and never sent unless the visitor address is resolved from a trusted proxy's `CF-Connecting-IP`.
- **Emergency Under Attack switch.** Switch a zone to Cloudflare's Under Attack mode by hand for 60 seconds to 24 hours, with an early restore and automatic retry. The token now also needs **Zone → Zone Settings → Edit** for this switch and for the connection test to pass.

### 4. A rebuilt dashboard

Guide: [Traffic dashboard and application protection](dashboard.md) · [Console design](design.md).

- **One design system in light and dark.** Colours, type sizes, spacing, control heights and motion come from one token set with contrast verified in both themes. The dashboard meets WCAG 2.2 AA checks for contrast, text size, target size, keyboard use and mobile navigation.
- **Task-based navigation.** The sidebar groups pages by task, with group tabs, a location header, a phone drawer and one clear main action per page. Views are addressed tabs and deep links.
- **Routed, deep-linkable pages.** Request details and the policy editor are document views with working back, reload and focus return; seeded exception drafts survive a reload. Activity separates Requests from the Audit trail.
- **Calmer everyday use.** Shared data reads reuse fresh results across pages; a failing section shows an inline error with Retry; loading, empty and filtered states are distinct; one status component gives the same meaning everywhere; confirmations use the in-system dialog; labels use plain words.
- **Tables and phone widths.** Compact rows, quiet row menus, clickable request rows, and an open action menu stays open through a background refresh.
- **First start.** With no application the dashboard shows **Add your first application**; an application that only watches says so and offers **Start blocking**.

### 5. First start, installers and platforms

Guide: [Get your first application protected](getting-started.md).

- **One-line installer.** The script checks the host, Docker and ports, installs into `~/aegis-waf` without Git or Python, creates the keys and waits until Aegis is healthy. The default stays `latest`. `--version stable` picks the newest finished release; a version tag stays on that version.
- **Dashboard over HTTPS on the private network.** New Docker installs serve the dashboard on this computer's private network address with `MANAGEMENT_TLS=auto`; `--local-only` keeps it on this computer. A computer with only a public address keeps it on localhost and prints an SSH tunnel; it is never published on a public address.
- **Older releases install too.** A release without automatic HTTPS, such as `v1.0.0`, installs with the dashboard on `http://localhost` for this computer only and prints the tunnel command. A second run changes nothing, restarts a stopped installation, and prints one update command.
- **First start without a script.** When `/config` is mounted, Aegis creates a missing encryption key and setup code there with owner-only permissions. `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME`, `DATABASE_USER` and `DATABASE_PASSWORD` or `DATABASE_PASSWORD_FILE` work as separate settings.
- **Management HTTPS from first start.** `MANAGEMENT_TLS=auto` uses a stored certificate when one exists, or a generated self-signed certificate stored encrypted in PostgreSQL and shared by replicas. Plain HTTP on the management port redirects to HTTPS.
- **Clusters and Unraid.** `--target kubernetes`, `okd` or `openshift` installs into the current cluster context; Kubernetes and OKD remain experimental. The Unraid Community Apps template and guide are available and marked beta until tested on a real Unraid server. See [Kubernetes and OKD](kubernetes.md) and [Aegis on Unraid](unraid.md).

### 6. Application access and identity

Guide: [Application access](application-access.md).

- **Open paths.** An application's access settings can leave up to 32 exact or prefix paths out of the sign-in requirement, with allowed methods and optional source addresses. Only the login is skipped; inspection, rate limits, bot checks, network policy and rules stay on. Ambiguous or rewritten path spellings never open an exception.
- **Identity headers.** Applications can receive the signed-in visitor's subject, user name, email and groups in `X-Aegis-Identity-*` headers or one custom header per field. Incoming copies are stripped, values are encoded and bounded, and values stay out of logs, samples and exports.
- **Signed identity token.** An application can instead or also receive a short-lived ES256 token. Aegis publishes the public key set at `/__aegis/auth/jwks` on the application origin and rotates keys with a verification overlap.
- **Sign-in starts only on page navigation.** A subresource request to an expired login answers `401` without starting a sign-in or using the sign-in limit.
- **Authentik guide.** A step-by-step guide covers an application with its own OIDC login and one behind an Authentik proxy outpost. See [Put applications behind an Authentik login](authentik.md).

### 7. Inspection, streaming and API contracts

Guide: [Request and response body inspection](body-inspection.md) · [API contract validation](api-contract.md).

- **WebSocket control and inspection.** A policy can allow or refuse WebSocket upgrades, restrict `Origin`, and cap message size, message rate and open sockets per client. Client text messages are inspected in Observe or Block; in Block a harmful message is held and the socket closes before the message reaches the upstream. Close summaries never store message content. Existing policies stay Off and new policies start in Observe. See [WebSocket connection control](body-inspection.md#websocket-connection-control).
- **API contract validation.** Observed traffic is counted per endpoint, optional enforcement can block schema violations and undeclared endpoints per application with endpoint-scoped exceptions, and compact reads expose the inventory, violations and undeclared endpoints to agents. Number and repeated-header validation is stricter.
- **Text and document media.** gRPC-Web text frames are decoded and inspected instead of refused; INI, TOML and N-Triples documents sent as `text/plain` are inspected; a literal percent sign in a `text/plain` body stays text. XML document text values are inspected whether or not the markup waiver is on. See the changed defaults under [Before you upgrade](#before-you-upgrade).
- **Field-declaration learning.** With `field_learning` observing an application, Aegis drafts declarations from observed shapes, lets an operator or agent accept, edit or reject them with an audit record, and reports drift between observed traffic and stored declarations without changing inspection.

### 8. Deception, bot control and client risk

Guide: [Selective self-hosted bot verification](bot-protection.md) · [Client risk scoring](client-risk-scoring.md).

- **Deception options are off by default and per policy.** Hidden link injection adds one accessible hidden link before the closing body on chosen pages; robots.txt `Disallow` paths become deception traps; form honeypot fields add one hidden field to eligible forms and remove it on submission. Each records a client-risk signal and never blocks on its own. See [Recent controls in policies](policies.md#configure-the-recent-controls).
- **Bot intelligence stage 2.** Optional session-behaviour, endpoint-sequence and Aegis-observed bot-reputation signals feed the client risk score. They are off by default, kept in replica memory under a keyed identity, and never exported or correlated across applications.
- **Untrusted proxy notice.** Protection status reports when visitors resolve to a proxy address because client-address headers are not trusted, and now covers direct traffic mixed with proxied traffic, other client-address headers and repeated header lines.
- **Client risk enforcement** counts refused attacks again in its score and uses the existing graduated tiers.

### 9. Agents and automation

Guide: [External agents through MCP](agent-access.md).

- **Proposals with human approval.** A key with the new `propose` permission can stage a management change with its simulation and a readable difference. The **Proposals** page lets a scoped administrator approve or reject it; approval simulates again and applies as that administrator.
- **Clearer agent reads.** `management_read` performs GET routes only, list tools return short summaries by default with `detail: "full"` on request, and `get_agent_skill` reads references on demand. The bundled skill includes a live-attack response playbook.
- **Explanations and simulations.** `explain_request` and `POST /api/request-explanations` return the decision, deciding layer, rule IDs, score and offline unknowns without touching the application. Simulation reports include the same explanation, flood-limit effects on policy assignment, coverage and withheld-receipt reasons, and suggest the narrowest scoped exception. Up to 100 test payloads fit one receipt.
- **Change feed and filters.** `GET /api/changes` and `get_changes` return what changed since a cursor; access logs and exports accept `method` and `after_id` filters. Simulation receipts are scoped to their dependencies, so unrelated changes no longer void them.
- **Clear refusals.** Management saves, policy edits, simulations and guarded mutations return stable codes, offending fields, received values and limits.

### 10. Observability, alerts and certificates

Guide: [Metrics and observability](observability.md) · [Alerts](alerts.md) · [Certificates](certificates.md).

- **Certificates follow the CA's renewal advice.** ACME certificates use RFC 9773 renewal information when the CA provides it, and the planned renewal time shows its source. New installations seed **Certificate close to expiry** (following each certificate's renewal schedule) and **Failed certificate renewals** inbox rules; existing installations get one-click offers.
- **More useful alerts.** New installations start with one cautious **Unusual blocked requests** rule; existing installations get a one-click offer and are never changed silently. New triggers cover storage pressure and growth, new suggestions and connection-limit refusals. Storage alerts record when they clear.
- **Database storage is reported before it fills.** Status and Prometheus report database size, volume space and growth when the database volume path is readable; a shared sample table keeps recent history. Retention is never changed automatically.
- **Better request and event records.** Request events now carry a normalized `path_class`; `SECURITY_EVENT_USER_AGENT=true` adds an optional bounded user agent. The event schema documents every field. Request details and access logs name the matched CRS target per rule (marked as untrusted text), framing refusals write a blocked access row, and shutdown flushes the final committed audit and access rows.

## Before you upgrade

Back up PostgreSQL and the external encryption key together before updating, as described in [backups and recovery](deployment.md#backups-and-recovery). Update every replica before relying on new policy fields or publishing a schema-5 rule feed.

### Changed defaults

- **Community rule set.** Existing following policies without a stored choice move once to the Recommended set, and the shipped **Baseline protection** policy narrows from all 100 community rules to the 42 reviewed recommended rules. To keep the previous behaviour for a policy, choose **All available** under **Official update set** in Policies. See [Rule feeds](rule-feeds.md) and [the upgrade note](updating.md#rule-retirement-metadata-and-recommended-selection-schema-65).
- **Regex pre-filter.** `managed_signatures.rx_prefilter` is on for every policy with managed signatures, including existing ones. Detection is unchanged; set it to `off` to restore the previous engine build cost.
- **Prose confirmation.** `managed_signatures.prose_confirmation` is on by default for existing and new policies. It waives some ordinary text and keeps some sentences refused as known false alarms; set it to `off` to restore the previous judgement.
- **Alerts.** New installations seed three inbox-only alert rules and never create a destination automatically. Existing installations keep their rules and receive one-click offers for the new certificate rules.
- **Installer default.** The one-line installer still defaults to `latest`. `--version stable` selects the newest finished release and a version tag stays on that version.
- **Management HTTPS on new installs.** `MANAGEMENT_TLS=auto` is the default for the one-line installer on a private network. `MANAGEMENT_TLS=true` and `false` keep their previous behaviour.

### Changed decisions on requests

- **Security corrections change some decisions in both directions.** Some requests that passed before are now inspected or refused, and several false-positive corrections let ordinary input pass. Review the [security advisories](https://github.com/nextgridit-team/Aegis-WAF/security/advisories) and the [managed-signature settings](managed-signatures.md) before switching a policy to Block.
- **Text media types are accepted and inspected.** With `managed_signatures.text_media_types` on (default), gRPC-Web text frames and `text/plain` INI, TOML and N-Triples documents are inspected instead of refused; CSV, TSV, CSP reports and `text/plain` beacons are accepted. Set `text_media_types` to `off` or configure an explicit `allowed_content_types` list to restore the previous content-type refusal.
- **Waiver switches no longer stop inspection.** `managed_signatures.xml_document_confirmation: off` stops confirming the markup-waiver cases, but XML document text values are still inspected. `managed_signatures.decode_inspection: off` restores the previous behaviour for the added joined-text inspection. Policies with those switches set may see new refusals.
- **Strict parsing is refused before forwarding.** A query string with a raw semicolon, an invalid percent escape or more than 10,000 parameters now answers `400 Bad Request` (`unparseable_query`) instead of being forwarded with parts dropped. A urlencoded form body with a raw semicolon or an invalid percent escape answers `400` with rule 200002 in Block; Observe records it and forwards the body. Valid percent-encoded delimiters still pass. Live-traffic API reads reject unknown query parameters with `400`.
- **Application sign-in.** Only a top-level page navigation starts an application sign-in; subresource requests answer `401` without starting a sign-in or consuming the sign-in limit.

### New limits

- **Assigned rules.** A workspace holds up to 10,000 distinct assigned rules instead of 1,000 assigned instances; each policy still holds at most 100 rules, and applications sharing a policy share its compiled rules. Older releases count instances per application and refuse a workspace above their own ceiling. See [Assigned rule instances](updating.md#assigned-rule-instances-10000) and [Resource limits](resource-limits.md#rules-policies-and-compiled-engines).
- **Open public connections.** Total open public connections default to `min(container memory / 4 / 128 KiB, 75% of the open-file limit)` with 4096 when neither is readable, and the per-address default is one eighth of the total (clamped 64–1024). Trusted-proxy addresses are exempt from the per-address limit and the management listener is never counted. `MAX_OPEN_CONNECTIONS` and `MAX_CONNECTIONS_PER_ADDRESS` override the defaults. The runtime memory limit is lowered to 85% of a finite container memory limit unless `GOMEMLIMIT` is set, and new connections are refused at 90% memory use until use falls below 85%. See [HTTP listeners](resource-limits.md#http-listeners).
- **HTTP/2 rapid reset.** Each connection allows 100 client `RST_STREAM` frames in a 10-second window; past the budget the framing guard closes the connection before the stream reaches the server.
- **Slow request bodies.** A connection can hold at most 16 and a client address at most 32 of the 64 shared inspection reservations while a body is still arriving (a trusted proxy with a reliable client address uses the client-address bound alone). Past the bound, Block answers `503` and Observe records busy and allows.
- **Shared rate state.** One client identity (site plus resolved client address) holds at most a quarter of a replica's shared-backend work slots across all paths; beyond it, enforcing controls answer `503` and other paths record a signal.
- **Agent endpoint.** Each replica admits 64 concurrent MCP requests, 24 per key and 16 authorization checks, and waits up to two seconds before answering `429` with `Retry-After: 1`; simulations keep 2 per replica. WebSocket policies default to 64 KiB messages, 100 messages per second per socket and 10 open sockets per client when enabled. See [Resource limits](resource-limits.md).

### Schema, cache and external requirements

- **Database schema version 75.** Migrations since v1.0 are additive and need no operator action; the latest adds `rule_feeds.notice` with an empty default. Update every replica before relying on new fields.
- **Sealed recovery cache format 22.** The first start after upgrade rejects an older sealed cache and rebuilds it from PostgreSQL, so PostgreSQL must be reachable on that start.
- **Rule-feed channel.** Startup moves an existing official subscription from the legacy manifest or former release address to the schema-5 descriptor while keeping its identity, name and policy selections. Older binaries cannot parse a signed schema-5 descriptor; deploy a verifying image to every replica before merging a schema-5 release branch. See [Packaged community releases](updating.md#packaged-community-releases).
- **PostgreSQL driver.** `pgx` moves to v5.14.1. PostgreSQL 14 is no longer supported by the driver; the supported deployment is PostgreSQL 18. `sslmode=verify-ca` without a configured root certificate now verifies the host name; configure `sslrootcert` or use `sslmode=verify-full`. See [PostgreSQL driver upgrade](updating.md#postgresql-driver-pgx-v5141-upgrade).
- **Cloudflare token.** The connection token now also needs **Zone → Zone Settings → Edit** for the Under Attack switch and for the connection test. Existing tokens keep blocklist and automatic-block functions meanwhile.
- **Console behind a CDN or caching proxy.** Purge the console's cached files once after the first update to this version, then reload the page.

### What is no longer there

- **PostgreSQL 14 support** is gone with the driver upgrade; use PostgreSQL 18.
- **The 50-custom-policy cap on configuration import** is removed; import now creates custom policies like `POST /api/policies`, whose cap was removed earlier. Existing validation still applies.
- **The all-100 baseline default** is gone: following policies adopt the 42-rule Recommended set unless you choose **All available**.
- **The installer's default switch to `stable`** is gone: `latest` stays the default, and a release without automatic HTTPS installs on localhost instead of stopping with an error.
- **Cosign 2.x cannot verify release images.** Use cosign 3; a `no signatures found` answer from cosign 2.x does not mean the image is unsigned. See [Image publishing](image-builds.md).

## Known limits that matter most

Read the full list in [Current limitations](limitations.md).

- **Inspection is bounded.** Request and optional response limits, streaming windows, WebSocket text-only inspection and unsupported body types mean some traffic is not inspected. Response inspection is opt-in, and binary WebSocket messages, binary gRPC and HTTP/3 bodies are not inspected.
- **Shared budgets and high availability are optional.** Local counters are per replica unless shared rate state is configured. `compose.ha.yaml` is a reference topology; PostgreSQL failover and its recovery point remain your deployment's job, and a single PostgreSQL remains a single point of failure.
- **Some operations need PostgreSQL during an outage.** Running replicas keep served routes, certificates and policies, but sign-in, administrative changes, metrics authentication, new CAPTCHA verification and HTTP-01 lookup need the database. Default cold starts stay unready; a configured sealed cache permits bounded-staleness recovery.
- **Access logging prioritizes forwarding.** The asynchronous queue can lose records under saturation, outages or crashes; the optional access spool makes flushed batches durable before the database write.
- **Encryption covers secrets, not every database value.** Private keys and saved credentials use application encryption; public certificate chains, configuration and logs are outside that layer. Back up PostgreSQL and the external key together, and protect host storage yourself.
- **Bot identity is not proven and guards are partial.** CAPTCHA, header signals and behavioural scores are bounded, and community guards cover documented mechanisms only. Network-layer DDoS protection still requires infrastructure in front of Aegis.

## Measured results

Only figures recorded in the guides with a date and commit are quoted here. The current scorecard (2026-12-30, commit `93deb99e`) reports:

- GoTestWAF attack test cases blocked: **674 of 675 (99.9%)** — goal 90% or more, met.
- GoTestWAF benign probes blocked: **7 of 141 (4.96%)** — goal 5% or less, met.
- Everyday synthetic corpus blocked: **41 of 1,247 (3.3%)** — v1.1 goal 3% or less, not met.

Read the conditions, commands and the latest figures in [Scorecard measurements](scorecard.md) and [Performance measurements](benchmarks.md).
