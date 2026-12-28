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

Aegis is an open-source, self-hosted application security gateway that drops in between your firewall and the HTTP(S) applications you host. It terminates TLS, forwards requests to your upstreams, and screens each request with OWASP Core Rule Set (CRS) signatures, community mitigations and your own rules before it reaches the application. Certificates, policies and request history are managed from one browser dashboard, and an optional management MCP endpoint lets your own AI agent investigate traffic and operate protections. It runs as two containers — Aegis and PostgreSQL — on your own Docker host, or experimentally on Kubernetes or OKD, and is aimed at self-hosters and small teams rather than multi-tenant or CDN-scale deployments.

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

[Get started](#getting-started) · [Is Aegis right for you?](#is-aegis-right-for-you) · [Status](#project-status-and-releases) · [Performance and accuracy](#performance-and-protection-at-a-glance) · [Documentation](docs/README.md) · [Glossary](docs/glossary.md) · [Security](docs/security.md) · [What changed](CHANGELOG.md) · [Project site](https://www.nextgridit.com/products/aegis-waf/) · [Report an issue](https://github.com/nextgridit-team/Aegis-WAF/issues)

<a id="quickstart"></a>
<a id="deploy-with-docker-compose"></a>

## Getting started

Three steps: create your secrets, start Aegis, open the dashboard. You need **Git**, **Python 3** and one of these:

| Run it on | Best for |
| --- | --- |
| [Docker](#docker) | One server or a home lab. The simplest choice. |
| [Kubernetes](#kubernetes) | A cluster you already run, including k3s. |
| [OKD or OpenShift](#okd-or-openshift) | An OKD or OpenShift cluster. |

The image runs on Linux/amd64 and 64-bit ARM (`linux/arm64`): Raspberry Pi 4 and 5 with a 64-bit system, and Macs with Apple silicon through Docker. ARM is experimental until [#708](https://github.com/nextgridit-team/Aegis-WAF/issues/708) has measured it.

### 1. Create your secrets

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
```

This writes four files to `secrets/`. Keep a copy somewhere safe: without the encryption key, a database backup cannot restore your certificate keys and saved passwords.

### 2. Start Aegis

#### Docker

Needs Docker with Compose v2, and ports 80 and 443 free.

```sh
docker compose up -d --wait
```

Ports 80 and 443 already in use? Try it on other ports:

```sh
HTTP_PUBLISH=127.0.0.1:18080 HTTPS_PUBLISH=127.0.0.1:18443 docker compose up -d --wait
```

#### Kubernetes

```sh
kubectl create namespace aegis-waf
kubectl -n aegis-waf create secret generic aegis-waf-secrets --from-file=secrets/
kubectl apply -k deploy/kubernetes
kubectl -n aegis-waf rollout status deployment/aegis-waf
```

Then make the dashboard available on your computer, and leave this running:

```sh
kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090
```

#### OKD or OpenShift

```sh
oc new-project aegis-waf
oc create secret generic aegis-waf-secrets --from-file=secrets/
oc apply -k deploy/okd
oc rollout status deployment/aegis-waf
```

Then make the dashboard available on your computer, and leave this running:

```sh
oc port-forward deployment/aegis-waf 9090:9090
```

The Kubernetes and OKD files are new and experimental. [Public address, updates and storage](docs/kubernetes.md).

### 3. Open the dashboard

Show your setup code:

```sh
cat secrets/bootstrap_secret
```

Open **http://localhost:9090** on the same machine, enter the code and create your administrator. There is no default password.

> [!WARNING]
> Keep the dashboard off the public internet. To open it from another computer, set up [HTTPS for the dashboard](docs/deployment.md#remote-https-management) first; plain HTTP will not keep you signed in.

**Next:** [protect your first application](#protect-your-first-application). Later: [choose a version and update](docs/getting-started.md#choose-an-image-tag-and-update) · [back up](docs/deployment.md#backups-and-recovery) · [change ports](docs/deployment.md#listener-mappings).

## Protect your first application

1. **Add a certificate.** In **Certificates**, request a free one or upload your own. [Certificate setup](docs/certificates.md).
2. **Add your application.** In **Applications**, enter its hostname and the address where it runs now, then choose **Test upstream**. Don't use `localhost` for that address: it would mean Aegis itself. [Upstream setup](docs/upstreams.md).
3. **Send traffic through Aegis.** Point the application's DNS name at Aegis.
4. **Watch, then block.** New applications start in **Observe**: attacks are recorded but still get through. Check for false alarms, then choose **Start blocking**.

Once the application is blocking, an obvious injection probe — `<script>alert(1)</script>` in a query parameter — is answered with the Aegis block page and recorded with its matched rules. Open **Dashboard** or the application's **Recent traffic** to inspect the decision.

Each application then shows one protection state, the first thing you see in **Applications** and on the **Dashboard**:

| State | Meaning |
| --- | --- |
| Protected | Every client scope is inspected and blocks attacks. |
| Watching | Every client scope is inspected, but nothing blocks. |
| Partly protected | Client scopes differ, for example a blocking default with an observing or uninspected range. |
| Not protected | The application is enabled but no client scope is actively inspected. |
| Off | The application is disabled. |

When an application has an uninspected client scope, eligible administrators can use **Start watching** to assign the Observe baseline. Once the application is watching, **Start blocking** switches a solely used watching policy to blocking after confirmation, or moves the application to a matching blocking policy when the watching policy is shared with other applications, leaving those applications untouched. [Understand protection](docs/applications.md#understand-protection).

See the [guided setup and investigation workflow](docs/getting-started.md) for signature browsing, exclusions and internal/external assignments. Bot/flood controls and request-content evidence require explicit configuration.

## What Aegis does

Aegis sits between your visitors and the applications you host, and decides what reaches them. Each application gets its own protection policy: OWASP CRS signatures, optional response inspection, your own rules, the community rule feed and targeted exclusions. You can use different policies for internal and external sources, tune signatures in Observe with a 1–5 Sensitivity control and curated sets, and import an OpenAPI contract to inventory endpoints and validate requests in Observe. [Policies](docs/policies.md) · [Managed signatures](docs/managed-signatures.md) · [Rule catalogues](docs/rule-feeds.md) · [API contract](docs/api-contract.md).

**Decide who reaches an application.** Accept or refuse clients with address objects, geographic rules, trusted proxies, headers, HSTS and HTTP flood limits. Selective self-hosted CAPTCHA challenges suspicious clients, known crawlers can be verified against vendor ranges, and declared trap paths receive a decoy instead of reaching the application. [Address objects](docs/address-objects.md) · [Geolocation](docs/geolocation.md) · [Headers and CIDRs](docs/headers-and-cidrs.md) · [Bot protection](docs/bot-protection.md) · [Policies](docs/policies.md).

**See what happened.** Inspect recorded requests, matched rules and live traffic on the dashboard, keep 24 hours of traffic-log history by default on new installations, and export structured JSON events or Prometheus metrics to your own collector or SIEM. Alerts notify your destinations or call a signed webhook. [Dashboard](docs/dashboard.md) · [Request details](docs/request-investigation.md) · [Logging](docs/logging.md) · [Metrics](docs/observability.md) · [Alerts](docs/alerts.md).

**Operate it with your own agent.** The optional management MCP endpoint gives your agent scoped, expiring keys, a downloadable skill and an enforced offline impact simulation before any live protection change. Your agent and model run outside Aegis; there is no built-in inference. [Agent access](docs/agent-access.md) · [Management API](docs/management-api/README.md).

**Put a login gate in front of selected applications.** Use OIDC (authorization code with PKCE) or LDAP, allow only configured groups or roles, and revoke application sessions. MFA and session policy remain your identity provider's responsibility. [Application access](docs/application-access.md).

**Handle APIs and streams.** Choose Website, API or SSE/streaming per application; API and SSE hosts return JSON denials instead of browser CAPTCHA, and policies can set method controls and connection, duration and idle limits. [Protocol coverage](docs/protocol-coverage.md) · [Streaming profiles](docs/management-api/10-streaming-profiles.md).

**Score client risk.** A policy's `client_risk` setting accumulates a decayed per-client score from managed-rule hits, scanner paths, upstream errors, challenge failures, flood denials, deception trap hits and harvested canary credentials. Observe records the `risk_elevated` signal; Enforce acts on the tier ladder up to a 24-hour block, with permanent blocks never automatic, and agents and the investigation view can list, explain and forgive records. [Client risk scoring](docs/client-risk-scoring.md).

**Manage certificates in the browser.** Request and renew ACME certificates through Cloudflare DNS-01 (including wildcards) or HTTP-01, upload PEM certificates, or request an early renewal without restarting. [Certificates](docs/certificates.md) · [Cloudflare DNS-01](docs/cloudflare.md).

**Own the deployment and your data.** The app runs as non-root with a read-only root filesystem and encrypts private keys and saved credentials with an external key that rotates online. There is no analytics, telemetry or phone-home; outbound requests go only to integrations you configure. [Security boundaries](docs/security.md) · [Encryption at rest](docs/encryption-at-rest.md) · [Deployment](docs/deployment.md#encryption-key-rotation).

## How it runs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/request-path-dark.png">
  <img src="docs/graphics/request-path-light.png" alt="A visitor and an attacker both reach Aegis, which checks that the request is valid, that the visitor is allowed in, the request rate, known attack patterns and your own rules. The visitor reaches your application. The attacker is blocked, and the reason is logged. Both show up in the live view, for you and for your agent." width="100%">
</picture>

Each replica runs the complete application. PostgreSQL holds authoritative configuration and persistent state; routing and certificate selection use atomically swapped memory snapshots. Local rate budgets are per replica. Optional [Redis/Dragonfly counters](docs/shared-rate-state.md), configured under **System**, share budgets across replicas; the default deployment still needs only Aegis and PostgreSQL. The [high-availability reference deployment](docs/high-availability.md) puts two replicas behind a TCP load balancer with a database recovery approach and a rehearsed failure runbook. See [architecture and failure behavior](docs/architecture.md) and [inspection limits](docs/body-inspection.md). The graphics illustrate shipped capabilities; [design notes](docs/graphics/README.md) explain their scope.

A small reference installation used under 1 GB of memory across both containers (`docker stats`, 2026-11-13); that is a reference point, not a minimum or a capacity guarantee. [Deployment requirements](docs/deployment.md#requirements-and-image).

## Is Aegis right for you?

**A good fit** if you already run Docker or a Kubernetes cluster, terminate TLS at your edge, and can give Aegis a reachable HTTP(S) upstream per application. It is aimed at self-hosters and small teams who want CRS signatures, custom rules, certificate automation and request history in one place.

**A poor fit** if you need network-layer DDoS absorption, a global CDN or managed WAF service, multi-tenant WAF administration, or WebSocket and binary gRPC body inspection.

Adjacent references: [comparison with HAProxy, NGINX Proxy Manager and SafeLine](docs/proxy-comparison.md) · [full limitations](docs/limitations.md) · [security model](docs/security.md).

## Project status and releases

Aegis is an early, actively developed implementation; the first signed release candidate was [v0.1.0-rc1](https://github.com/nextgridit-team/Aegis-WAF/releases) (2026-11-18), and version tags start with `v1.0.0`. Releases are tagged `v<major>.<minor>.<patch>` and published as GitHub Releases with signed artifacts: the image digest, the community rule package and the release descriptor are signed with cosign keyless OIDC and verified in CI. Pin a version tag or its digest for a production deployment; `latest` follows main and is rebuilt every night, so it changes between updates. Check the matching entry in the dated [change history](CHANGELOG.md).

Some upgrades change the PostgreSQL schema or the sealed cache format and require the published sequence in [updates](docs/updating.md); others need only a pull and recreate. There is no automatic updater, Docker-socket mount or sidecar worker.

The [v1.0 milestone](https://github.com/nextgridit-team/Aegis-WAF/milestone/1) holds the exit criteria for the first stable release — protection accuracy, security gates in CI, client risk scoring and the core agent toolkit — and [v1.1](https://github.com/nextgridit-team/Aegis-WAF/milestone/2) collects everything else. This README lists shipped behavior; the [change history](CHANGELOG.md) is the record of what shipped and when.

## Performance and protection at a glance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/graphics/results-dark.png">
  <img src="docs/graphics/results-light.png" alt="99.6% of attack tests blocked, goal 90% or more. 5.0% of harmless test requests blocked, goal 5% or less. 5.4% false alarms on everyday requests, goal 3% or less, not met yet. 0.45 milliseconds added to each request. The tables below have the details." width="100%">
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

GoTestWAF counts test cases, not individual requests: a case counts as blocked only when every encoder and placeholder variant of its payload is blocked. The legitimate corpus is 747 synthetic requests across 69 categories; 40 were blocked in total, including the policy's deliberate method, body-size and argument limits. The 3% false-positive target misses at 5.4% and was moved to v1.1 by owner decision; v1.0 is judged on attacks blocked and publishes both false-positive numbers. With declarations covering the corpus's code, shell, SQL and markdown posting fields, 38 of 747 legitimate requests (5.1%) were blocked on commit `428f67b` (2026-12-25, same baseline policy and 747-request corpus; [#503](https://github.com/nextgridit-team/Aegis-WAF/pull/503)). On the held-out encoded-prose set, 9 of 9 attacks were blocked and 0 of 10 benign look-alikes were blocked. The [accuracy program](https://github.com/nextgridit-team/Aegis-WAF/issues/145) traces each remaining miss to a root cause and ships detection content through the community rule feed — read these numbers as a dated snapshot of active work, not a guarantee. Reproduce with `python3 tests/efficacy.py` from the repository root.

The [change history](CHANGELOG.md) carries the earlier false-positive runs and the detections added since.

## Screenshots

![Aegis dashboard showing application traffic, protection outcomes and system metrics](docs/screenshots/overview.png)

_Actual application screens with isolated test traffic and example domains. [Screenshot provenance](docs/screenshots/README.md) covers the set and the one command that retakes it._

![Live page in Simple view with status first, the world map, what traffic reaches, the trend, ranked lists and the request log](docs/screenshots/live-page/live-page-simple-1440-light.png)

Open **Dashboard → Live traffic** to answer, in order, whether everything is all right, where traffic comes from, what it reaches and what happened, with one filter for everything. Switch between **Simple** and **Analyst**; Analyst adds the rules that fired, the full request table and the copy actions.

![Live page in Analyst view with copy summary, the rules that fired and the full request table](docs/screenshots/live-page/live-page-analyst-1440-light.png)

![Live page in Simple view at phone width, with status, incidents and the figures stacked above the map and log](docs/screenshots/live-page/live-page-390-light.png)

The dashboard supports light and dark themes. See more screens for [certificates](docs/screenshots/certificates-current.png), [signature sets](docs/screenshots/signature-sets.png), [community rule catalogue](docs/screenshots/rule-catalogue.png), [policies](docs/screenshots/policies.png), [agent access](docs/screenshots/agent-access.png), [System and metrics](docs/screenshots/system.png), [self-hosted verification](docs/screenshots/bot-challenge.png), and [alerts](docs/screenshots/alerts.png).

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
