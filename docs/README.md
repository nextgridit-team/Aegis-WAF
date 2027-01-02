# Aegis documentation

[Project overview and quickstart](../README.md) · [Change history](../CHANGELOG.md) · [Current limitations](limitations.md) · [Security model](security.md)

New to the terminology? Open the dashboard’s **Help & glossary**, or read the [plain-language glossary](glossary.md). Click **?** beside a setting for a short explanation and its detailed guide.

For everything Aegis does in technical terms, read [Features and technical overview](features.md).

Start in **[Applications](applications.md)** to review routing, certificates, effective protection and recent requests for one application, or to connect your first application.

## Install and operate

| Goal                                                                         | Guide                                                                                     |
| ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Install with one line and protect your first application                    | [Guided setup](getting-started.md)                                                        |
| Deploy with Compose or Dockge, configure HTTPS management, scale and back up | [Deployment and operations](deployment.md)                                                |
| Deploy on Kubernetes, OKD or OpenShift | [Kubernetes and OKD](kubernetes.md) · [Helm chart](helm-chart.md) |
| Install on Unraid with Community Apps | [Unraid template and guide](unraid.md) |
| Install on a Proxmox VE host in its own container | [Proxmox VE guide](proxmox.md) |
| Install on Portainer from its template list | [Portainer template and guide](portainer.md) |
| Choose a finished release or pin a signature-verified image digest | [Deployment and operations](deployment.md#production-deployment-with-a-pinned-digest) |
| Pull images and plan upgrades or rollback                                    | [Update and recover](updating.md) · [Image publishing](image-builds.md)                   |
| Understand replicas, cached configuration and database failure               | [Architecture](architecture.md) · [Optional sealed recovery cache](snapshot-cache.md)     |
| Run replicas behind a load balancer and rehearse each failure                | [High-availability reference deployment](high-availability.md)                            |
| Set up TLS and renew certificates                                            | [Certificate lifecycle and storage](certificates.md) · [Cloudflare DNS-01](cloudflare.md) |

[Test upstream connectivity and configure private TLS trust](upstreams.md).

## Protect applications

| Goal                                                    | Guide                                                                                                                                                                                                                                       |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Require visitor sign-in and restrict application groups | [OIDC and LDAP application access](application-access.md)                                                                                                                                                                                   |
| Put apps behind an Authentik login                        | [Authentik login guide](authentik.md)                                                                                                                                                                                   |
| Coordinate flood/bot budgets across replicas            | [Optional shared counters](shared-rate-state.md)                                                                                                                                                                                            |
| Enforce blocks at Cloudflare's edge with one blocklist  | [Cloudflare edge connection](cloudflare-edge.md)                                                                                                                                                                                             |
| Assign policies and source-specific protection          | [Policies](policies.md) · [Temporary blocks](temporary-blocks.md) · [Emergency rules](emergency-rules.md)                                                                                                                                     |
| Say when an attack is better stopped outside Aegis       | [Suggestions](suggestions.md)                                                                                                                                                                                                              |
| Validate API requests against an imported OpenAPI contract | [API contract validation](api-contract.md)                                                                                                                                                                                                  |
| Load CRS, curate detection sets and tune sensitivity    | [Managed signatures](managed-signatures.md)                                                                                                                                                                                                 |
| Author rules and synchronize external rule sources      | [Custom rules](rules.md) · [Shared catalogues and rule feeds](rule-feeds.md) · [Packaged distribution](rule-feed-distribution.md) · [Contribute a rule](rule-contributions.md) · [Retirement and selection design](rule-feed-retirement.md) |
| Tune inspection bounds and false positives              | [Body inspection controls](body-inspection.md) · [Security tuning](security-tuning.md)                                                                                                                                                      |
| Configure trusted proxies, headers and CIDR exemptions  | [Headers and client identity](headers-and-cidrs.md)                                                                                                                                                                                         |
| Configure selective local CAPTCHA and scoped clearance  | [Bot protection](bot-protection.md)                                                                                                                                                                                                         |
| Understand client risk scoring and its enforcement tiers | [Client risk scoring design record](client-risk-scoring.md)                                                                                                                                                                                                |
| Reuse addresses and groups                              | [Address objects](address-objects.md)                                                                                                                                                                                                                      |
| Download Geo data and apply geographical decisions      | [Geolocation](geolocation.md)                                                                                                                                                                                                               |

## Observe and investigate

[Configure alerts, notification destinations and AI wake-up](alerts.md).

| Goal                                            | Guide                                                                                   |
| ----------------------------------------------- | --------------------------------------------------------------------------------------- |
| Scrape Prometheus and collect structured events | [Metrics and observability](observability.md)                                           |
| Understand dashboard metrics and traffic views  | [Dashboard](dashboard.md)                                                               |
| Inspect an individual request                   | [Request investigation](request-investigation.md)                                       |
| See requests from many addresses that behave alike | [Attacker view](attacker-view.md)                                                     |
| Slow, check or block a whole group with an end time | [Attacker-view group actions](attacker-group-actions.md)                          |
| Collect structured security events              | [Logging and SIEM integration](logging.md) · [JSON Schema](security-events.schema.json) |
| Control request-content retention and redaction | [Evidence privacy](evidence-privacy.md)                                                 |
| Evaluate performance and review current scorecard measurements | [Benchmarks](benchmarks.md) · [Scorecard measurements](scorecard.md) · [Proxy comparison and its limits](proxy-comparison.md) |

## Security, automation and development

| Goal                                                           | Guide                                                                          |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| Understand protection boundaries and operator responsibilities | [Security model](security.md) · [Encryption at rest](encryption-at-rest.md)    |
| Understand request framing, normalisation and parser differentials | [Request framing and normalisation](request-framing.md)                       |
| Sign administrators in locally or through one OIDC provider  | [Security model](security.md)                                                 |
| Report a vulnerability privately                               | [Security policy](../SECURITY.md)                                              |
| Connect your own agent                                         | [Management MCP, scoped keys and portable skill](agent-access.md)              |
| Use the management API                                         | [API reference](management-api/README.md)                                      |
| Build, test and inspect verification results                   | [Development](development.md)                                                                                  |
| List every resource limit, its default and how to change it    | [Resource limits](resource-limits.md)                                          |
| Know what visitors see during a flood and what one replica can handle | [Flood test and capacity](flood-results.md)                             |
| Meet the engineering standard when changing Go code            | [Engineering standard](engineering-standards.md)                               |
| Update Coraza or the bundled OWASP CRS with a before/after comparison | [Protection updates](protection-updates.md)                                  |
| Rehearse a published image before adopting it                  | [Release gate rehearsal](operator-verification.md)                             |
| Understand the interface and reproduce screenshots             | [Dashboard design](design.md) · [Screenshot provenance](screenshots/README.md) |
| Maintain accurate public documentation                         | [Documentation guidelines](maintaining-documentation.md)                       |
| Follow how issues become reviewed, merged changes              | [Contributor workflow](agent-workflow.md)                                      |

## History, design records and proposals

These documents record past reviews, measurements, design decisions and proposals. They are not current configuration guides; the guides above and the README describe current behavior. Design records for shipped features keep their dated status header and are read with [current limitations](limitations.md).

- [Verification evidence](verification.md): dated records of checks performed during development, not a description of current behavior or a guarantee.
- [Limitations review](limitations-review.md): the dated capability review behind the current limitations page.
- [Dashboard redesign stage 1](dashboard-redesign.md): task-flow audit of the six operator jobs with screenshots, information architecture, design-system tokens, the WCAG 2.2 AA target and the stack decision, followed by the staged rebuild plan.
- [Client risk scoring design](client-risk-scoring.md): signals, decay, tiers, storage, management API and staging for cross-request client reputation; stages 2–5 (Observe, Enforce, operator tools and measured efficacy) are shipped.
- [AI-operator toolkit design](ai-operator-toolkit.md): measured MCP token costs per scenario, the ranked #199 candidates, grouped-block/posture/change-feed read tools and staged safety extensions for investigating agents.
- [Agent defence drills](agent-defence-drills.md): five rerunnable MCP-only scenarios (new CVE with and without a community rule, live attack, false-positive storm, unattended), their measured results and the ranked gaps filed from them.
- [MCP-only agent management workflows](agent-access-workflows.md): dated validation record for #1391: deterministic MCP-only scenarios for blocked-request investigation, false-positive tuning and rollback, application creation and certificate issuance and renewal with the local test CA, across workspace-wide, single-application, multi-application and tighten-only keys, with expected and observed outcomes and gaps.
- [Protocol coverage investigation](protocol-coverage.md): what body-inspecting WebSocket frames, binary gRPC and HTTP/3 would cost, priced against the current engine.
- [Rule retirement metadata and selection policy](rule-feed-retirement.md): retirement metadata (`deprecated_by`/`supersedes`), the curated Recommended selection and the All available choice.
- [AI endpoint and external MCP protection profiles](ai-gateway-proposal.md) (proposed), including Ollama and the **LiteLLM gateway**.
- [AI use cases](ai-use-cases.md) and [implementation review](ai-use-cases-review.md): earlier investigation ideas.
- [Legacy AI-provider settings](ai-provider.md): historical configuration surface; it does not run an inference workflow.
- [Cloudflare rule design research](cloudflare-rule-design.md).
- [README and guide graphics](graphics/README.md): the illustrations and the recorded demo clip used in the README and guides, their scope, and the earlier [overview illustration](graphics/aegis-overview.png), [hand-authored gateway diagram](graphics/aegis-gateway.svg) and [request-path illustration](graphics/request-path-light.png) kept as history.
- [Research notes and inventories](research/kev-20261026/README.md).
- [Community release research (November 10, 2026)](research/community-20261110.md): the five guards added in release 9 against the then 95-rule catalogue; a dated research record, not the current catalogue.
