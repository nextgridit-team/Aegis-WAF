---
category: Added
title: published engineering standard, enforced lint and vulnerability checks in PR CI
---

- **Engineering standard.** `docs/engineering-standards.md` states the rules every change meets — errors checked or propagated with context, bounded execution, validated trust boundaries, unit size limits, single-owner resources, no secrets in logs, tested behavior, documented exports, no dead code, evidence before "done" — each with a compliant Go example, linked from the contribution guide and docs index.
- **Strict lint profile, ratcheted.** `.golangci.yml` (golangci-lint v2) carries the strict profile: the standard set plus bodyclose, contextcheck, cyclop, errchkjson, errorlint, exhaustive, forcetypeassert, funlen, gosec, misspell, nilerr, noctx, revive, rowserrcheck and related analyzers, with functions ≤ 60 lines, cyclomatic complexity ≤ 10 and nesting ≤ 4. PR CI lints only new and changed lines (`--new-from-rev` at the PR base), so the known legacy backlog (#202) does not block unrelated work while it is burned down package by package.
- **govulncheck in CI.** Every pull request and a weekly run on `main` fail on any reachable vulnerability.
- **`make lint`** runs the same pinned checks locally.
