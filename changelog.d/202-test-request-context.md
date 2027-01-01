---
category: Changed
title: Application test requests carry a context across the test files
---
- **Test HTTP requests use their context-carrying constructors.** `httptest.NewRequest`, `http.NewRequest`, `http.Get`, `net.DialTimeout`, `net.Listen`, `tls.DialWithDialer`, `exec.Command` and the healthcheck client's `Get` in 82 application test files now use the context-carrying form, passing the enclosing test context where one exists. Test-only change; no production code or test behaviour changes.
- **Evidence.** At the commit carrying this change, the strict profile reports 1,355 whole-repository findings, down from 1,558 before the change. The changed files carried 945 findings before and 742 after: 203 removed (188 `noctx`, 14 `errcheck` and 1 `revive` cleared where a rewritten line already carried the finding). No other file's findings changed; the remaining 11 `noctx` findings are in the application access test files, reserved for owner review.
