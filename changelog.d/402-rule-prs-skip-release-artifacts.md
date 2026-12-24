---
category: Changed
title: rule and detection PRs stop rebuilding the release artifacts
---

- **`build-rule-feed.py --check` gains a sources mode.** `--check --sources` validates every rule source and that the artifacts would build — reporting the release a rebuild would produce — without requiring the committed package and descriptor to be fresh. It is the CI mode for PRs that change rule sources without the artifacts.
- **`check-rule-revisions.py` gains `--pr`.** On source-only PRs the release-revision requirement is deferred to the community feed rebuild after merge; per-rule stable-ID and revision discipline is unchanged. PRs that do touch the descriptor, pushes to main and releases keep the full requirement.
- **Community rule validation picks the mode per PR.** PRs and merge groups that do not touch `release.json` or `community-rules.zip` are checked in sources mode; pushes to main, releases and artifact-touching PRs (including the rebuild PR) run the full freshness check, so a stale artifact can never ship.
- **Rule and detection PRs no longer conflict on the artifacts.** Each carries only its source files and tests; after merges the community feed rebuild PR regenerates both artifacts from main. `tests/rule-revisions.py` pins the contract: a source-only change passes sources mode and fails the full check, and regeneration passes both.
