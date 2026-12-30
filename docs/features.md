# Features and technical overview

The [README](../README.md) is the short introduction. This page lists what Aegis does in technical terms, with a link to the guide for each part.

Aegis is a web application firewall (WAF), reverse proxy and TLS gateway. It sits between your firewall and the HTTP(S) applications you host, terminates TLS, screens each request and forwards what it allows. It runs as two containers, Aegis and PostgreSQL.

## What Aegis does

Aegis sits between your visitors and the applications you host, and decides what reaches them. Each application gets its own protection policy: OWASP CRS signatures, optional response inspection, your own rules, the community rule feed and targeted exclusions. You can use different policies for internal and external sources, tune signatures in Observe with a 1–5 Sensitivity control and curated sets, and import an OpenAPI contract to inventory endpoints, validate requests in Observe and optionally enforce schema violations and undeclared endpoints per application. [Policies](policies.md) · [Managed signatures](managed-signatures.md) · [Rule catalogues](rule-feeds.md) · [API contract](api-contract.md).

**Decide who reaches an application.** Accept or refuse clients with address objects, geographic rules, trusted proxies, headers, HSTS and HTTP flood limits. Selective self-hosted CAPTCHA challenges suspicious clients, known crawlers can be verified against vendor ranges, and declared trap paths receive a decoy instead of reaching the application. [Address objects](address-objects.md) · [Geolocation](geolocation.md) · [Headers and CIDRs](headers-and-cidrs.md) · [Bot protection](bot-protection.md) · [Policies](policies.md).

**See what happened.** Inspect recorded requests, matched rules and live traffic on the dashboard, keep 24 hours of traffic-log history by default on new installations, and export structured JSON events or Prometheus metrics to your own collector or SIEM. Alerts notify your destinations or call a signed webhook. [Dashboard](dashboard.md) · [Request details](request-investigation.md) · [Logging](logging.md) · [Metrics](observability.md) · [Alerts](alerts.md).

**Operate it with your own agent.** The optional management MCP endpoint gives your agent scoped, expiring keys, a downloadable skill and an enforced offline impact simulation before any live protection change. Your agent and model run outside Aegis; there is no built-in inference. [Agent access](agent-access.md) · [Management API](management-api/README.md).

**Put a login gate in front of selected applications.** Use OIDC (authorization code with PKCE) or LDAP, allow only configured groups or roles, revoke application sessions, leave named paths such as webhooks and health checks out of the sign-in requirement, and optionally pass the signed-in subject, user name, email and groups to the application through fixed or custom headers. MFA and session policy remain your identity provider's responsibility. [Application access](application-access.md).

**Handle APIs and streams.** Choose Website, API or SSE/streaming per application; API and SSE hosts return JSON denials instead of browser CAPTCHA, and policies can set method controls and connection, duration and idle limits. [Protocol coverage](protocol-coverage.md) · [Streaming profiles](management-api/10-streaming-profiles.md).

**Score client risk.** A policy's `client_risk` setting accumulates a decayed per-client score from managed-rule hits, scanner paths, upstream errors, challenge failures, flood denials, deception trap hits (including visits to an enabled hidden-link trap path), robots.txt-disallowed paths, honeypot form-field submissions and harvested canary credentials. Observe records the `risk_elevated` signal; Enforce acts on the tier ladder up to a 24-hour block, with permanent blocks never automatic, and agents and the investigation view can list, explain and forgive records. [Client risk scoring](client-risk-scoring.md).

**Manage certificates in the browser.** Request and renew ACME certificates through Cloudflare DNS-01 (including wildcards) or HTTP-01, upload PEM certificates, or request an early renewal without restarting. [Certificates](certificates.md) · [Cloudflare DNS-01](cloudflare.md).

**Enforce blocks at Cloudflare's edge.** Connect a Cloudflare API token, choose which proxied applications take part, then set one blocklist and allowlist of address groups for both Aegis and Cloudflare. Aegis creates and repairs only its own IP list and per-zone rule, previews changes before saving and keeps blocking when Cloudflare cannot be reached. Automatic blocks during an attack are off by default and can be watched before they are sent, each with an end time and bounded limits. An emergency switch turns on Cloudflare's Under Attack mode for one zone with an end time, after which Aegis restores the earlier security level. [Cloudflare edge connection](cloudflare-edge.md).

**Own the deployment and your data.** The app runs as non-root with a read-only root filesystem and encrypts private keys and saved credentials with an external key that rotates online. There is no analytics, telemetry or phone-home; outbound requests go only to integrations you configure. [Security boundaries](security.md) · [Encryption at rest](encryption-at-rest.md) · [Deployment](deployment.md#encryption-key-rotation).

## How it runs

Each replica runs the complete application. PostgreSQL holds authoritative configuration and persistent state; routing and certificate selection use atomically swapped memory snapshots. Local rate budgets are per replica. Optional [Redis/Dragonfly counters](shared-rate-state.md), configured under **System**, share budgets across replicas; the default deployment still needs only Aegis and PostgreSQL. The [high-availability reference deployment](high-availability.md) puts two replicas behind a TCP load balancer with a database recovery approach and a rehearsed failure runbook. See [architecture and failure behavior](architecture.md) and [inspection limits](body-inspection.md). The graphics illustrate shipped capabilities; [design notes](graphics/README.md) explain their scope.

A small reference installation used under 1 GB of memory across both containers (`docker stats`, 2026-11-13); that is a reference point, not a minimum or a capacity guarantee. [Deployment requirements](deployment.md#requirements-and-image).

## Current limits

Aegis is under active development. Body inspection is bounded and response inspection is opt-in. Streaming detections occur after delivery; binary WebSocket messages, binary gRPC and unsupported types have no body inspection, and client WebSocket text message inspection follows the policy's Observe or Block mode. Bot scoring remains heuristic even with CAPTCHA. Local budgets and connection limits are per replica; shared request-rate counters require optional Redis/Dragonfly. Access logs are asynchronous and best effort, with an optional disk spool that makes flushed batches durable across database outages and restarts; administrative changes use transactional audits. Existing replicas retain loaded configuration during database outages; default cold starts and management authentication need PostgreSQL. Aegis runs no built-in AI traffic analysis. Encryption keys rotate online through a previous-key ring while a background worker re-seals rows. Read the [full limitations](limitations.md) and [security model](security.md) before deployment.

## Releases and versions

Aegis is an early, actively developed implementation; the first signed release candidate was [v0.1.0-rc1](https://github.com/nextgridit-team/Aegis-WAF/releases) (2026-11-18), and version tags start with `v1.0.0`. Releases are tagged `v<major>.<minor>.<patch>` and published as GitHub Releases with signed artifacts: the image digest, the community rule package and the release descriptor are signed with cosign keyless OIDC and verified in CI. Pin a version tag or its digest for a production deployment; `latest` follows main and is rebuilt every night, so it changes between updates. Check the matching entry in the dated [change history](../CHANGELOG.md).

Some upgrades change the PostgreSQL schema or the sealed cache format and require the published sequence in [updates](updating.md); others need only a pull and recreate. There is no automatic updater, Docker-socket mount or sidecar worker.

The [v1.0 milestone](https://github.com/nextgridit-team/Aegis-WAF/milestone/1) holds the exit criteria for the first stable release — protection accuracy, security gates in CI, client risk scoring and the core agent toolkit — and [v1.1](https://github.com/nextgridit-team/Aegis-WAF/milestone/2) collects everything else. These guides list shipped behavior; the [change history](../CHANGELOG.md) is the record of what shipped and when.
