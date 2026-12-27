---
category: Added
title: Compare protection before and after a Coraza or CRS update with one command
---
- **One command compares two versions case by case.** `python3 tests/compare-protection.py --before <ref> --after HEAD --out <dir>` builds both versions, runs the efficacy harness with generated value variations against each isolated stack, runs the bundled-set rule number check in both trees, and writes a Markdown table for the pull request and a machine-readable JSON result.
- **Pass means protection did not regress.** The result passes only when no attack blocked before gets through, no normal request that passed is blocked, no case is unresolved, failed or missing, no generated variation blocked before is not blocked after, both runs inspected every value completely with the detection pack mounted, the harmless control values passed, and the rule number check passed.
- **Generated value variations.** Recorded held-out attack values are replayed in query, form, JSON and Base64 forms, and commands are varied with prefixes, separators and options under the baseline policy with the detection pack mounted.
- **Update guide.** [Protection updates](../docs/protection-updates.md) describes the daily check for new stable Coraza and CRS releases, one pull request per release with the comparison, security releases first, and the merge rule that the comparison must pass beside the normal review and required checks without a new workflow permission or secret.
