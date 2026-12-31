<!-- Community rule submissions: use ?template=community-rule.md instead. See docs/agent-workflow.md. -->

Closes #

## What changed and why

<!-- Code changes add a changelog fragment changelog.d/<issue>-<slug>.md instead of editing CHANGELOG.md; docs-only and test-only changes excepted. -->

## Acceptance criteria (from the issue)

- [ ]

## Verification

<!-- Paste the gate summary: gofmt, go vet, go test -race, integration (tests/go-integration.py),
     plus dashboard build / rule-feed check when web/ or rules/ changed. Say what was not run. -->

```text

```

## Generated-request comparison

- [ ] This change lets a rule, a pass or a cache read less: `python3 tests/compare-generated.py --before-image <before> --after-image <after> --out <dir>` was run and the report is attached (see `docs/development.md`). Otherwise not applicable.

## Risk and rollback

<!-- Migrations, config/env changes, behaviour changes visible to operators, how to revert. -->

## License

- [ ] I contribute this under the terms in [CONTRIBUTING.md](https://github.com/nextgridit-team/Aegis-WAF/blob/main/CONTRIBUTING.md), including the right for NextGridIT LLC to license it commercially.
