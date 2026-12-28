---
category: Changed
title: Browser suites register themselves instead of sharing a workflow list
---
- **Browser suites register themselves.** Each dashboard browser fixture is one `tests/<name>-ui.cjs` file (or a `tests/<name>-ui/` folder with a suite entry), discovered in sorted order by `tests/browser_suites.py`; the workflow and local `make browser-suites` run no longer carry a suite list, and the per-suite `tests/package.json` scripts are removed. A suite states requirements such as its own port or fixture in its `aegis-browser-suite` header, a Playwright file that is neither registered nor explicitly skipped fails discovery, and an empty suite set fails the run.
- **Evidence.** The discovery check finds 26 suites, keeping all 23 that the previous workflow list ran and adding the three existing `*-ui.cjs` fixtures (`client-risk-notice`, `rule-activation-notice`, `rule-set-update`) that were not in it; all 26 pass against the built dashboard bundle.
