---
category: Changed
title: Remaining bodyclose, staticcheck, unparam and related lint findings cleared in the application test files
---
- **Test helpers and assertions follow the strict lint profile.** Response bodies are closed, HTTP statuses use the standard constants, error comparisons use `errors.Is` and `errors.As`, test helpers drop unused parameters and results, and redundant assignments are removed across 30 test files. No production code or test behaviour changes.
- **Evidence.** At the commit carrying this change, the strict profile reports 1,558 whole-repository findings, down from 1,601 before the change. The changed files carried 448 findings before and 405 after: 43 removed (13 bodyclose, 8 staticcheck, 5 unparam, 4 wastedassign, 3 ineffassign, 2 errorlint, 2 misspell, 1 contextcheck, 1 exhaustive, plus 1 each of errcheck, errchkjson, noctx and revive cleared where an edited line touched them). No other file's findings changed, and the remaining findings in the changed files are errcheck, revive, noctx and errchkjson. Focused package tests pass on the changed tree.
