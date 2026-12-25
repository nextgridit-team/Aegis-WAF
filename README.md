# Aegis WAF

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/banner-dark.png">
  <img src="docs/graphics/banner-light.png" alt="Aegis WAF, the free, self-hosted web firewall your AI agent can run. Attacks stop at the shield while visitors pass through to your applications." width="100%">
</picture>

**A self-hosted application security gateway: web application firewall, reverse proxy and TLS for the applications you host — operable by your own AI agent.**

[![Build and publish](https://github.com/nextgridit-team/Aegis-WAF/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/nextgridit-team/Aegis-WAF/actions/workflows/image.yml)
[![Release](https://img.shields.io/github/v/release/nextgridit-team/Aegis-WAF)](https://github.com/nextgridit-team/Aegis-WAF/releases)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-167565)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/go-1.26-00ADD8)](go.mod)
[![Docs](https://img.shields.io/badge/docs-index-167565)](docs/README.md)

Aegis is an open-source, self-hosted application security gateway that drops in between your firewall and the HTTP(S) applications you host. It terminates TLS, forwards requests to your upstreams, and screens each request with OWASP Core Rule Set (CRS) signatures, community mitigations and your own rules before it reaches the application. Certificates, policies and request history are managed from one browser dashboard, and an optional management MCP endpoint lets your own AI agent investigate traffic and operate protections. The supported deployment is two containers — Aegis and PostgreSQL — on your own Docker host, aimed at self-hosters and small teams rather than multi-tenant or CDN-scale deployments.

Project page: **https://www.nextgridit.com/products/aegis-waf/**. Bugs and feature requests: [Issues](https://github.com/nextgridit-team/Aegis-WAF/issues).

## Why Aegis exists

Attacks on web applications are automated and fast, and protection that depends on reviewing logs after the fact arrives too late. Aegis puts request screening, certificate automation and request history in one gateway, so a small team can see what is happening to its traffic and answer with policy. It is a security gateway, not a SOC platform: Aegis exports structured events and metrics to the collector and SIEM you already run instead of rebuilding them.

Two properties make that practical:

- **It stays out of the way.** In the published small-request test from 2026-10-25 below, the bundled CRS baseline added roughly 0.45 ms to mean latency over the direct path, in a two-container deployment you own.
- **Your agent can operate it.** The management MCP endpoint gives an agent scoped, expiring keys, a downloadable skill, and an enforced offline impact simulation before any live protection change. Your agent and model run outside Aegis; there is no built-in inference.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/agent-loop-dark.png">
  <img src="docs/graphics/agent-loop-light.png" alt="Your AI agent sees an attack, tests a fix in a dry run, applies it and checks the result. If something is wrong, it goes back to the last version. Untested protection changes are refused, and every change is recorded with who made it. It works with your own agent, through MCP." width="100%">
</picture>

_Example with made-up numbers. The agent is your own and connects over MCP; Aegis terminates TLS, screens each request and forwards what it allows._

[Get started](#quickstart) · [Is Aegis right for you?](#is-aegis-right-for-you) · [Status](#project-status-and-releases) · [Performance and accuracy](#performance-and-protection-at-a-glance) · [Documentation](docs/README.md) · [Glossary](docs/glossary.md) · [Security](docs/security.md) · [What changed](CHANGELOG.md) · [Project site](https://www.nextgridit.com/products/aegis-waf/) · [Report an issue](https://github.com/nextgridit-team/Aegis-WAF/issues)

<a id="deploy-with-docker-compose"></a>

## Quickstart

Use a Linux/amd64 Docker host with **Compose v2+**, **Git** and **Python 3**, and ports 80/443 free for the default mappings. The commands below use the `latest` image; [Choose an image tag and update](#choose-an-image-tag-and-update) below explains the choices and how to update. A version tag is the steady choice for production.

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
docker compose up -d --wait
```

Compose pulls the public `ghcr.io/nextgridit-team/aegis-waf:latest` image. No source build or registry login is required. The [checked-in compose.yaml](compose.yaml) defines the complete two-container deployment; the bootstrap script creates its secrets once and refuses to overwrite existing material.

Confirm the management listener before opening the browser:

```sh
curl -fsS http://127.0.0.1:9090/livez    # {"alive":true}
curl -fsS http://127.0.0.1:9090/readyz   # {"ready":true}
```

`livez` proves the process is running. `readyz` reports whether a configuration snapshot has loaded and returns 503 until then. Both are management-listener endpoints.

Open **http://localhost:9090 on the Docker host**, read the generated setup code, then create your administrator in the browser:

```sh
cat secrets/bootstrap_secret
```

Choose a unique 14–72-byte password. There are no default credentials; the setup code cannot reset an existing account. Administrators can also sign in through a single OIDC identity provider; a first sign-in provisions the account, and the local password stays available as the recovery path ([security model](docs/security.md)).

| Listener   | Default host mapping    | Purpose                                        |
| ---------- | ----------------------- | ---------------------------------------------- |
| HTTP       | `0.0.0.0:80 → 8080`     | Application HTTP and HTTP-01 challenges        |
| HTTPS      | `0.0.0.0:443 → 8443`    | Protected applications and TLS termination     |
| Management | `127.0.0.1:9090 → 9090` | Dashboard, management API and health endpoints |

> [!WARNING]
> Keep administration separate from public application traffic. The management listener is loopback-only by default; reaching it from another machine requires [remote HTTPS management](docs/deployment.md#remote-https-management), because a plain HTTP LAN address cannot retain the required Secure session cookie.

**Evaluating without public ports?** Publish loopback-only alternatives instead of 80/443:

```sh
HTTP_PUBLISH=127.0.0.1:18080 HTTPS_PUBLISH=127.0.0.1:18443 docker compose up -d --wait
```

Keep those variables for later Compose commands, or store them in `.env`. HTTP-to-HTTPS redirects still target public port 443, so reach the alternative HTTPS port explicitly. [Listener mappings](docs/deployment.md#listener-mappings).

### Choose an image tag and update

| Tag | What you get |
| --- | --- |
| `latest` | Every change on main as soon as it is merged and its build has passed. Newest features and fixes, and things can change between two updates. |
| A version tag, such as `v1.0.0` | Changes only when you choose another version. The choice for production. |
| A pinned digest | The strictest form of a version: the exact image, fixed until you change it. |

`compose.yaml` uses `latest` when `AEGIS_IMAGE` is not set. For a version, set `AEGIS_IMAGE` in `.env` in the deployment directory (version tags start with `v1.0.0`; check the [releases](https://github.com/nextgridit-team/Aegis-WAF/releases) for what is published):

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:v1.0.0
```

Nothing updates itself. Before you update, back up the PostgreSQL database and keep the external encryption key with the backup: an update can change the database schema, and going back to an older image needs the backup ([backup steps and the encryption key](docs/deployment.md#backups-and-recovery)).

```sh
umask 077
docker compose exec -T db pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

To update `latest`, pull and start again in the same directory:

```sh
docker compose pull app
docker compose up -d --no-deps --wait app
```

To update to a version tag, change `AEGIS_IMAGE` in `.env` to the new version first, read the [release notes](https://github.com/nextgridit-team/Aegis-WAF/releases), then run the same commands. Keep the secret files and the PostgreSQL volume. `docker compose down` removes the containers; adding `-v` also deletes the database volume and its configuration and history.

**Common first-run snags.** `localhost:9090` means the Docker host's loopback. If ports 80/443 are taken, set `HTTP_PUBLISH`/`HTTPS_PUBLISH`. An upstream of `localhost` points at the Aegis container, not your host.

For custom ports, native management TLS, backups and multiple replicas, see [deployment](docs/deployment.md).

## Protect your first application

1. **Get a certificate.** In **Certificates**, request one using your domains, email and a scoped Cloudflare API token, or upload a PEM certificate and key. DNS-01 does not require inbound port 80. [Certificate setup](docs/certificates.md).
2. **Connect your application.** Add its exact hostnames, reachable HTTP(S) upstream, endpoint type and certificate in **Applications**. Point client DNS and public traffic at Aegis. Use **Test upstream** to check connectivity before saving; private HTTPS backends support explicit per-host certificate trust. Configure trusted proxies first if another proxy sits in front. [Upstream setup](docs/upstreams.md).
3. **Assign a policy.** Select the included **Baseline protection** policy for CRS protection, or create a custom policy in **Policies** with Standard sensitivity and Observe mode. The baseline uses Block mode, paranoia level 1, threshold 5 and a 1 MiB body limit, with all shipped community mitigations enabled. It takes effect only when assigned; review application compatibility and use Observe while tuning.

With the baseline assigned, an obvious injection probe — `<script>alert(1)</script>` in a query parameter — is answered with the Aegis block page and recorded with its matched rules. Open **Dashboard** or the application's **Recent traffic** to inspect the decision.

Community mitigations are reviewed under **Policies → Edit → Community mitigations**, with enable/disable and all/individual selection; the baseline selects every bundled community mitigation. Review coverage and legitimate application operations before assigning it; these partial mitigations do not replace vendor fixes. [Catalogue workflow](docs/rule-feeds.md).

Each application then shows one protection state, the first thing you see in **Applications** and on the **Dashboard**:

| State | Meaning |
| --- | --- |
| Protected | Every client scope is inspected and blocks attacks. |
| Watching | Every client scope is inspected, but nothing blocks. |
| Partly protected | Client scopes differ, for example a blocking default with an observing or uninspected range. |
| Not protected | The application is enabled but no client scope is actively inspected. |
| Off | The application is disabled. |

When an application is not inspected, eligible administrators can use **Start watching** to assign the Observe baseline, or **Start blocking** to switch a solely used watching policy to blocking after confirmation. [Understand protection](docs/applications.md#understand-protection).

See the [guided setup and investigation workflow](docs/getting-started.md) for signature browsing, exclusions and internal/external assignments. Bot/flood controls and request-content evidence require explicit configuration.

## What Aegis does

- **Give each application its own protection.** Apply reusable policies with OWASP CRS request signatures, optional response inspection, custom rule groups, synchronized rule feeds and targeted exclusions. Use different policies for internal and external sources, and import each application's OpenAPI contract to inventory its endpoints and validate requests against it in Observe.
- **Operate it with your own agent.** The optional management MCP endpoint offers scoped, expiring keys — bound to chosen applications, optionally tighten-only (they may raise protections but never loosen them, under hard caps) — a downloadable agent skill and an enforced offline impact simulation before live protection changes; every operation and payload is documented in the [management contract](docs/management-api/README.md). Your agent and model run outside Aegis; no built-in inference is required. [Agent access](docs/agent-access.md).
- **Tune signatures to the application.** Start custom policies in Observe with a 1–5 Sensitivity control. Build reusable curated sets from installed CRS detections, then select them per policy. Published selections stay pinned while you review source updates. [Sensitivity and curated sets](docs/managed-signatures.md#sensitivity-and-curated-sets).
- **Choose targeted mitigation rules.** The [community catalogue](docs/rule-feeds.md) syncs independently versioned CVE rules every 12 hours through a compact release descriptor and package. Policies can follow the official feed automatically, adopting validated additions, revisions and withdrawals on sync, or keep pinned selections that change only when you refresh them. The shipped baseline follows the official feed and includes every bundled community mitigation, including the signed SecLang detection pack for attack classes CRS covers thinly. Review coverage and compatibility before assigning it.
- **Manage certificates in the browser.** Request and renew ACME certificates through Cloudflare DNS-01, including wildcards, or HTTP-01. Upload existing PEM certificates and request an early ACME renewal without restarting.
- **See what happened.** Inspect recorded requests and matched rules, follow live traffic maps, and collect structured JSON events or authenticated Prometheus metrics. Configure [alerts](docs/alerts.md) with notification destinations or a signed webhook to your own AI agent. Filter the dashboard by application or view the whole gateway.
- **Control who reaches your applications.** Reuse IP address objects and groups, configure trusted proxies, HSTS and headers, and tune CIDR/Geo decisions and HTTP flood rates. Selective self-hosted image/audio CAPTCHA challenges suspicious traffic and grants bounded clearance after a successful solve; known crawlers such as Googlebot can be verified against published vendor ranges and allowed or scored per policy; declared trap paths are answered with a bounded decoy instead of reaching the application, and rules can answer with deception instead of a plain block.
- **Put a login gate in front of selected applications.** Use OIDC (authorization code with PKCE) or LDAP, allow only configured groups or roles, and revoke application sessions. MFA and session policy remain the identity provider's responsibility. [Application access](docs/application-access.md).
- **Handle streaming APIs.** Choose Website, API or SSE/streaming per application. API/SSE return JSON denials without browser CAPTCHA. Policies provide API method controls and optional connection, duration and idle limits. Optional response inspection uses bounded overlapping windows for streams; it can stop future output but cannot retract bytes already delivered.
- **Keep your logs where you need them.** Completed requests, security decisions and administrative audits reach Docker stdout as structured JSON. Keep 24 hours of traffic-log history by default on new installations (existing installations keep their stored value; administrative audits keep a separate forensic window), adjust both under **System → Logs & retention**, and use your collector or SIEM for longer retention. [Logging guide](docs/logging.md).
- **Own the deployment.** The app runs as non-root with a read-only root filesystem. Private keys and saved provider credentials are encrypted before storage with an external encryption key, and [encryption key rotation](docs/deployment.md#encryption-key-rotation) moves sealed rows to a new key online while the old key stays readable in a previous-key ring. [Security boundaries](docs/security.md).
- **Keep your data on your host.** No analytics, telemetry or phone-home is built in. Aegis makes outbound requests only for integrations you configure (ACME, rule feed, Cloudflare DNS-01, identity provider, alert webhooks) and actions you start.

## How it runs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/request-path-dark.png">
  <img src="docs/graphics/request-path-light.png" alt="A visitor and an attacker both reach Aegis, which checks that the request is valid, that the visitor is allowed in, the request rate, known attack patterns and your own rules. The visitor reaches your application. The attacker is blocked, and the reason is logged. Both show up in the live view, for you and for your agent." width="100%">
</picture>

Each replica runs the complete application. PostgreSQL holds authoritative configuration and persistent state; routing and certificate selection use atomically swapped memory snapshots. Local rate budgets are per replica. Optional [Redis/Dragonfly counters](docs/shared-rate-state.md), configured under **System**, share budgets across replicas; the default deployment still needs only Aegis and PostgreSQL. The [high-availability reference deployment](docs/high-availability.md) puts two replicas behind a TCP load balancer with a database recovery approach and a rehearsed failure runbook. See [architecture and failure behavior](docs/architecture.md) and [inspection limits](docs/body-inspection.md). The graphics illustrate shipped capabilities; [design notes](docs/graphics/README.md) explain their scope.

A small reference installation used under 1 GB of memory across both containers (`docker stats`, 2026-11-13); that is a reference point, not a minimum or a capacity guarantee. [Deployment requirements](docs/deployment.md#requirements-and-image).

## Is Aegis right for you?

**A good fit** if you already run Docker Compose, terminate TLS at your edge, and can give Aegis a reachable HTTP(S) upstream per application. It is aimed at self-hosters and small teams who want CRS signatures, custom rules, certificate automation and request history in one place.

**A poor fit** if you need network-layer DDoS absorption, a global CDN or managed WAF service, multi-tenant WAF administration, or WebSocket and binary gRPC body inspection.

Adjacent references: [comparison with HAProxy, NGINX Proxy Manager and SafeLine](docs/proxy-comparison.md) · [full limitations](docs/limitations.md) · [security model](docs/security.md).

## Project status and releases

Aegis is an early, actively developed implementation; the first signed release candidate was [v0.1.0-rc1](https://github.com/nextgridit-team/Aegis-WAF/releases) (2026-11-18), and version tags start with `v1.0.0`. Releases are tagged `v<major>.<minor>.<patch>` and published as GitHub Releases with signed artifacts: the image digest, the community rule package and the release descriptor are signed with cosign keyless OIDC and verified in CI. Pin a version tag or its digest for a production deployment; `latest` follows main and is rebuilt every night, so it changes between updates. Check the matching entry in the dated [change history](CHANGELOG.md).

Some upgrades change the PostgreSQL schema or the sealed cache format and require the published sequence in [updates](docs/updating.md); others need only a pull and recreate. There is no automatic updater, Docker-socket mount or sidecar worker.

The [v1.0 milestone](https://github.com/nextgridit-team/Aegis-WAF/milestone/1) holds the exit criteria for the first stable release — protection accuracy, security gates in CI, client risk scoring and the core agent toolkit — and [v1.1](https://github.com/nextgridit-team/Aegis-WAF/milestone/2) collects everything else. This README lists shipped behavior; the [change history](CHANGELOG.md) is the record of what shipped and when.

Client risk scoring is shipped through enforcement. A policy's `client_risk` setting accumulates a decayed per-client score from managed-rule hits, scanner paths, upstream errors, challenge failures, flood denials, deception trap hits and harvested canary credentials. Observe mode records the `risk_elevated` signal on the access row; Enforce mode acts on the tier ladder — the challenge tier routes through the bot-challenge flow, the block tier answers `429` with `Retry-After` (default 10 minutes, doubling inside the decay window), and the long-block tier holds 24 hours; permanent blocks are never automatic. Agents can list and explain scored clients and forgive a record through the management catalogue, the dashboard policy editor exposes the risk section, and the investigation view carries a Risk column with a tier filter. [Client risk scoring](docs/client-risk-scoring.md).

## Performance and protection at a glance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/results-dark.png">
  <img src="docs/graphics/results-light.png" alt="97.2% of attack tests blocked, goal 90% or more. 5.0% of harmless test requests blocked, goal 5% or less. 5.6% false alarms on everyday requests, goal 3% or less, not met yet. 0.45 milliseconds added to each request. The tables below have the details." width="100%">
</picture>

| Workload                    | Requests/sec | Mean latency | p99 latency |
| --------------------------- | -----------: | -----------: | ----------: |
| Direct upstream             |       15,450 |     1.025 ms |    3.955 ms |
| Aegis, no rules             |       13,029 |     1.218 ms |    4.401 ms |
| Aegis, bundled CRS baseline |       10,808 |     1.471 ms |    3.793 ms |

**Lab reference, 2026-10-25 (dated snapshot, not current performance):** one verification run on an AMD Ryzen 9 7950X3D, Linux/amd64, Go 1.26.10. Each phase used 64,000 small HTTP/1.1 keep-alive GETs and 16 client threads. These measurements predate all-request stdout export, the Coraza v3.9.0 inspection update (2026-12-25) and client-risk scoring. PostgreSQL access logging and gateway instrumentation were on; evidence capture, response inspection and bot/flood controls were off. CRS used Block mode, PL1 and threshold 5, without exclusions. The CRS mean was approximately 0.45 ms above the direct path; its total mean was 1.47 ms. [Raw report](docs/benchmarks/platform-hardening-20261025.json).

All components shared a Docker host. These short tests are a reference for this workload, not production capacity; TLS handshakes, uploads and adversarial traffic need separate measurements. [Methodology, reproduction and raw reports](docs/benchmarks.md) · [Comparison with other proxies](docs/proxy-comparison.md).

**Protection accuracy, measured on main** (2026-12-25, commit `fa03188`; bundled baseline policy, CRS paranoia level 1, Block mode; GoTestWAF 0.5.8):

| Metric                                            | v1.0 exit criterion              | Measured                   |
| ------------------------------------------------- | -------------------------------- | -------------------------- |
| GoTestWAF attack test cases blocked                | ≥ 90%                            | 672/675 (99.6%)            |
| GoTestWAF benign probes blocked                   | ≤ 5%                             | 7/141 (4.96%)              |
| Detector false positives on the legitimate corpus | ≤ 3% (target moved to v1.1)     | 40 of 747 (5.4%) — not met |

GoTestWAF counts test cases, not individual requests: a case counts as blocked only when every encoder and placeholder variant of its payload is blocked. The legitimate corpus is 747 synthetic requests across 69 categories; 40 were blocked in total, including the policy's deliberate method, body-size and argument limits. The 3% false-positive target misses at 5.4% and was moved to v1.1 by owner decision; v1.0 is judged on attacks blocked and publishes both false-positive numbers (default settings and with declared fields). On the held-out encoded-prose set, 9 of 9 attacks were blocked and 0 of 10 benign look-alikes were blocked. The [accuracy program](https://github.com/nextgridit-team/Aegis-WAF/issues/145) traces each remaining miss to a root cause and ships detection content through the community rule feed — read these numbers as a dated snapshot of active work, not a guarantee. Reproduce with `python3 tests/efficacy.py` from the repository root.

The [change history](CHANGELOG.md) carries the earlier false-positive runs and the detections added since.

## Screenshots

![Aegis dashboard showing application traffic, protection outcomes and system metrics](docs/screenshots/overview.png)

_Actual application screens with isolated test traffic and example domains. [Screenshot provenance](docs/screenshots/README.md) covers the set and the one command that retakes it._

![Live traffic flow panel with request totals, the Internet, LAN and Aegis flow, and a status row per application](docs/screenshots/live-traffic-flow/live-traffic-flow-1440-light-closed.png)

Open **Dashboard → Live traffic map** to follow recorded traffic on the world map and in the **Live traffic flow** panel, which shows what is reaching your applications and what Aegis is stopping. The dashboard supports light and dark themes. See more screens for [certificates](docs/screenshots/certificates-current.png), [signature sets](docs/screenshots/signature-sets.png), [community rule catalogue](docs/screenshots/rule-catalogue.png), [policies](docs/screenshots/policies.png), [agent access](docs/screenshots/agent-access.png), [System and metrics](docs/screenshots/system.png), [self-hosted verification](docs/screenshots/bot-challenge.png), and [alerts](docs/screenshots/alerts.png).

![Curated signature set builder with a selected CRS SQL detection rule](docs/screenshots/curated-set-builder.png)

Choose the detection rules your application needs, then tune their sensitivity in its policy. [See the policy sensitivity control](docs/screenshots/policy-sensitivity.png) and [the full workflow](docs/managed-signatures.md#sensitivity-and-curated-sets).

## Documentation

Start with the **[documentation index](docs/README.md)**, or go directly to:

| Task                                         | Guide                                                                                                                                                                                                                                             |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Deploy, update and recover                   | [Deployment](docs/deployment.md) · [Updates](docs/updating.md) · [Architecture](docs/architecture.md) · [High availability](docs/high-availability.md)                                                                                             |
| Understand certificate and secret storage    | [Certificate lifecycle](docs/certificates.md) · [Encryption at rest](docs/encryption-at-rest.md) · [Encryption key rotation](docs/deployment.md#encryption-key-rotation)                                                                          |
| Apply signatures and tune protection         | [Policies](docs/policies.md) · [Managed signatures](docs/managed-signatures.md) · [Rule catalogues](docs/rule-feeds.md) · [Body inspection](docs/body-inspection.md) · [Security tuning](docs/security-tuning.md)                                 |
| Investigate requests and collect telemetry  | [Request details](docs/request-investigation.md) · [JSON security logs](docs/logging.md) · [Prometheus metrics](docs/observability.md) · [Evidence privacy](docs/evidence-privacy.md)                                                              |
| Scale shared rate budgets                    | [Redis/Dragonfly setup and failure behavior](docs/shared-rate-state.md)                                                                                                                                                                            |
| Configure country restrictions               | [Geo blocking in a policy](docs/geolocation.md#apply-geo-blocking-to-an-application)                                                                                                                                                              |
| Require application sign-in and group access | [OIDC and LDAP providers](docs/application-access.md)                                                                                                                                                                                             |
| Connect an external agent                    | [MCP access, permissions and skill](docs/agent-access.md)                                                                                                                                                                                        |
| Evaluate fit, alternatives and maturity       | [Comparison notes](docs/proxy-comparison.md) · [Project status](#project-status-and-releases) · [Limitations](docs/limitations.md)                                                                                                                   |
| Report a vulnerability privately             | [Security policy](SECURITY.md)                                                                                                                                                                                                                     |

## Current limits

Aegis is under active development. Body inspection is bounded and response inspection is opt-in. Streaming detections occur after delivery; WebSocket frames, binary gRPC and unsupported types have no body inspection. Bot scoring remains heuristic even with CAPTCHA. Local budgets and connection limits are per replica; shared request-rate counters require optional Redis/Dragonfly. Access logs are asynchronous and best effort, with an optional disk spool that makes flushed batches durable across database outages and restarts; administrative changes use transactional audits. Existing replicas retain loaded configuration during database outages; default cold starts and management authentication need PostgreSQL. Aegis runs no built-in AI traffic analysis. Encryption keys rotate online through a previous-key ring while a background worker re-seals rows. Read the [full limitations](docs/limitations.md) and [security model](docs/security.md) before deployment.

## Support, security and contributions

Maintained by [nextgridit-team](https://github.com/nextgridit-team), best effort. Use [GitHub Issues](https://github.com/nextgridit-team/Aegis-WAF/issues) for bugs and feature requests; include your image tag/digest, reproduction steps and sanitized logs. Omit passwords, tokens, private keys and captured request secrets.

For deployment planning, network placement or policy tuning, NextGridIT offers that work as a consulting engagement — see the [Aegis WAF product page](https://www.nextgridit.com/products/aegis-waf/) or [contact NextGridIT](https://www.nextgridit.com/contact/). The software itself stays free and open source, with every feature included. Companies that need other license terms can buy a [commercial license](#license).

Report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md) rather than in a public issue.

Anyone can [submit a community rule](CONTRIBUTING.md) through a reviewed pull request; include compatibility notes and positive/negative regression cases. For code changes, follow the [development and testing guide](docs/development.md).

## License

Aegis is free and open source under the [GNU Affero General Public License v3.0](LICENSE).

- **Use it freely**, at home or at work, for as many applications as you like. Running it in front of your applications does not affect their license.
- **Keep the credit.** Copies and modified versions keep the [copyright and credit notice](NOTICE.md).
- **Share your changes.** If you distribute a modified version, or let others use one over a network, offer them its source code under the same license.
- **Need other terms**, for example to put Aegis into a closed product? [Contact NextGridIT](https://www.nextgridit.com/contact/) about a commercial license.

This is a summary; the license and the notice are what count. The [community rules](rules/community/LICENSE) and the [agent skill](skills/aegis-waf/LICENSE) are MIT licensed, and earlier versions that were published under MIT stay available under it. Dependencies retain their own licenses; [third-party notices](third_party_licenses/) ship in the image under `/usr/share/licenses/aegis`.
