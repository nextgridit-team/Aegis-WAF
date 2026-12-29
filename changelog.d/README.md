# Changelog fragments

Unreleased changes live here as one markdown fragment per change, and
`CHANGELOG.md` is assembled from them — the release workflow folds every
fragment into a dated section at tag time. Do not edit `CHANGELOG.md`
directly for unreleased changes; PR hygiene fails such edits outside a
`release/*` branch.

## Naming

```
<issue>-<slug>.md        e.g. 231-inert-html-editor-saves.md
```

- `<issue>` is the number of the GitHub issue the change resolves.
- `<slug>` is lowercase letters, digits and hyphens, describing the change.
- `legacy-<slug>.md` exists only for entries migrated from CHANGELOG.md
  before the issue-per-change workflow; new fragments must carry an issue.

## Format

```markdown
---
category: Changed
title: Inert HTML in editor saves no longer counts as XSS
---
- **Ordinary CMS and editor saves pass by default.** …
- **Upgrade note.** …
```

- `category` is one of: Added, Changed, Fixed, Security, Upgrade note.
- `title` becomes the entry's heading; the issue number is appended
  automatically from the filename.
- The body after the second `---` fence is carried into `CHANGELOG.md`
  verbatim: what shipped, the evidence, and an `Upgrade note.` bullet when
  operators must act.

## Commands

```sh
python3 scripts/changelog.py check     # validate every fragment
python3 scripts/changelog.py preview    # render the would-be Unreleased section
python3 scripts/changelog.py assemble v0.1.1   # release time; adds the dated section below Unreleased
```

## Ordering

Assembly groups fragments by category (Added, Changed, Fixed, Security,
Upgrade note) and sorts within a category by issue number, newest first;
legacy entries come last. Docs-only and test-only PRs need no fragment; every
PR that changes code paths should carry one.
