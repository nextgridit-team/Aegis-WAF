# Contributing to Aegis

Anyone can propose a community mitigation through a fork and pull request, or
[request a rule](https://github.com/nextgridit-team/Aegis-WAF/issues/new?template=rule-request.yml).
No repository write access is needed. A maintainer reviews submissions before they
are accepted; passing automated checks alone is not approval.

See the **[rule contribution workflow](docs/rule-contributions.md)** for authoring,
local checks, review criteria, false-positive reports and publication. The
[community rule PR template](.github/PULL_REQUEST_TEMPLATE/community-rule.md)
provides the information reviewers need. Prefer one rule per PR; closely related
rules may share a submission when that makes review clearer.

<a id="scope"></a>

## What Aegis is, and what it won't become

Aegis is a **web application firewall first**. It decides which requests reach the
applications behind it, and shows why. It should stay small enough for one person to run
and understand.

Before you propose a feature, ask: **does it help decide which requests get through, or
help enforce or explain that decision?** If not, it belongs in another tool.

| Belongs in Aegis | Belongs somewhere else |
| --- | --- |
| Inspecting requests, responses and WebSocket messages | Scanning servers, networks or devices |
| Rules, exceptions, limits and sign-in in front of an application | Managing users or passwords for the applications themselves |
| Certificates for the applications it protects | Managing DNS, a CDN or a cloud account in general |
| Passing Aegis's own blocks to a service in front of it | Collecting or selling threat feeds |
| Showing what was blocked and why, with alerts | Long-term log storage, reports and case management (SIEM) |
| Tools for the owner's own AI agent | A built-in AI, or running agents |

Three more rules keep it that way:

- **It works by itself.** An outside service may add to Aegis, but is never needed, and nothing is sent anywhere the owner did not choose.
- **Protection before extras.** Fixing missed attacks and false alarms comes before new features.
- **Off until chosen.** A new feature must not change how existing installations behave after an update.

Not sure? Open an issue and describe the problem before you write code.

## License of contributions

Community rules and agent skill changes are contributed under the MIT license.
For everything else, you contribute under the [AGPL v3.0](LICENSE) with the terms in [NOTICE.md](NOTICE.md), and you
also give NextGridIT LLC a permanent, worldwide, royalty-free right to use, change and distribute your contribution under
other licenses, including commercial ones. You keep your copyright. Only submit work you have the right to
contribute on these terms.

## Making a change

For application changes, follow [development and verification](docs/development.md), and meet the
[engineering standard](docs/engineering-standards.md): `make lint` and the pull-request checks
enforce it on changed lines.
Every application change starts as an issue and lands through a reviewed pull request; see the
[issue → PR → review → merge workflow](docs/agent-workflow.md).
Describe every application change in a changelog fragment — a new
`changelog.d/<issue>-<slug>.md` file (see [changelog.d/README.md](changelog.d/README.md)) —
instead of editing `CHANGELOG.md`, which is assembled from fragments at release
time and fails PR hygiene when edited directly. Docs-only and test-only changes
need no fragment.
Use synthetic or sanitized fixtures. Do not submit credentials, personal traffic
or code copied without compatible licensing. Report security issues using the
[security guidance](docs/security.md).
