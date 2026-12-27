---
category: Changed
title: Matrix tests run in parallel parts under one final required check
---
- **The complete matrix tests no longer run in one job close to its ten-minute limit.** The PR integration workflow runs the tests in three parts side by side, split by measured processor time so that the two heaviest tests never share a part; each part has a Go timeout of 8 minutes inside a 10-minute job, so a slow run stops in the test binary and names the test. The `Complete matrix tests without race` check keeps its name as one final job that passes only when every part passed, and fails when a part failed, was skipped or was cancelled. Every test runs in exactly one part, and `tests/matrix_tests.py --check` together with the workflow tests refuse a part list that does not cover the complete matrix list once. No check is removed and no permission is added.
- **Upgrade note.** No operator action; nothing published, tagged or installed changes.
