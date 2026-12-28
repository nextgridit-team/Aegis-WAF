---
category: Changed
title: The complete browser suite runs before dashboard changes are merged
---
- **Complete browser suite before merge.** `.github/workflows/complete-browser-suite.yml` adds a required `Complete browser suite` check that runs once in the merge queue, on the merged result, when a change touches `web/`, `tests/browser.cjs` or `tests/acme-browser.py`. The rule lives in `scripts/browser-scope.py` and is read from the base commit, with renames counted under both paths. Other changes and pull requests report the job as skipped, which GitHub counts as passed; a failed or cancelled run does not pass, and an unreadable or failed classification runs the suite instead of skipping it. The existing fixture browser suites and the nightly browser workflow stay unchanged, and no permission or secret is added.
- **Upgrade note.** No operator action; the workflow change needs the second review.
