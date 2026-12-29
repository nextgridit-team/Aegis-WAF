---
category: Fixed
title: Changelog assembly keeps the Unreleased section and consumes fragments in one commit
---
- **Assembling a release keeps the `## Unreleased` pointer.** `scripts/changelog.py assemble` places the dated section below the retained pointer in newest-first order, accepts an already-assembled changelog only for its own version, and refuses a second assembly of a version whose dated section is already present while fragments remain. The release workflow builds the descriptor branch update — signed descriptor, signed package, assembled changelog and consumed fragment deletions — as one commit through the Git data API instead of one API delete per fragment.
