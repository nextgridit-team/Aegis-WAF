---
category: Added
title: The full browser suite runs every night and on demand
---

- **Nightly browser suite.** The new `Nightly browser suite` workflow runs `python3 tests/acme-browser.py` every night at 03:43 UTC on `main` and can be started by hand from the Actions tab. It builds its own `aegis-waf:ui-verification` image, has a 20-minute time limit, read-only permissions and no repository secrets, and pins every action to a commit. A failed run is red and keeps its screenshots and logs as an artifact for seven days. It is not a merge check and is not called by the image or release workflows.
- **Contract check and guide.** `tests/nightly-browser_test.py` guards the schedule, trigger, permissions, image build, action pins, artifact retention and non-blocking references, and runs in the browser-suites workflow on pull requests. `docs/verification.md` states when the suite runs and how to run it locally with `make browser-test` or a prebuilt image.
