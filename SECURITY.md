# Security policy

Aegis is a security product, so please report suspected vulnerabilities privately rather than in a public issue.

## Reporting a vulnerability

Use GitHub's private advisory form:

https://github.com/nextgridit-team/Aegis-WAF/security/advisories/new

Include, where you can:

- the version (such as `v1.0.1`), image tag or digest, and whether the deployment is the stock `compose.yaml`;
- the affected component and the relevant configuration (policy mode, trusted proxies, optional features enabled);
- reproduction steps or a proof of concept, using synthetic data;
- the observed impact and any preconditions.

Do not include production credentials, private keys, customer traffic or personal data. Redact anything you must show.

## What to expect

Aegis is maintained on a best-effort basis. There is no bug bounty and no guaranteed response time; we aim to acknowledge a complete report within five business days, confirm or dispute the finding, and agree on disclosure timing before any public write-up. Please allow a reasonable window to ship a fix before publishing details.

## Scope

In scope: the application image, the supplied Compose deployment, the management API and MCP endpoint, the shipped dashboard, and the rule-feed tooling in this repository.

Out of scope: findings that require a compromised host or Docker daemon; vulnerabilities in upstream dependencies without an Aegis-specific impact (report those upstream); and configuration the documentation already warns about, such as publishing the management listener as plain HTTP on a non-loopback address or assigning the baseline policy to an upload-dependent application without reviewing the community guards.

## Supported versions

| Version | Security fixes |
| --- | --- |
| [Newest stable release](https://github.com/nextgridit-team/Aegis-WAF/releases/latest) | Yes, in a new release |
| `latest` image (development builds of `main`) | Yes, in a new build |
| Older releases, release candidates and older `sha-…` builds | No, please update |

Before you report, please check whether the problem still exists in the newest stable release or on `main`. If you can't, report it anyway and name the version you looked at.

Published security advisories are [listed on GitHub](https://github.com/nextgridit-team/Aegis-WAF/security/advisories).

See the [security model](docs/security.md) for protection boundaries and [current limitations](docs/limitations.md) for known constraints.
