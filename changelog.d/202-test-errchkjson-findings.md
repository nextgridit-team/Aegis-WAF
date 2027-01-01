---
category: Changed
title: Remaining unchecked JSON marshal findings cleared in the application test files
---
- **Test helpers check their JSON marshal errors.** Unchecked `encoding/json.Marshal` calls in 19 application test files now use the shared checked test helper or return or report the error at the call site. Test-only change; no production code or test behaviour changes.
- **Evidence.** Measured with the strict profile and reporting caps disabled: at base `3794bb56` the whole repository reported 1,355 findings and the 19 changed files carried 285 (errcheck 197, revive 60, errchkjson 28); at the commit carrying this change the whole repository reports 1,299 and the same files carry 229 (errcheck 169, revive 60), 56 removed with no other file changed. The remaining 12 errchkjson findings are in the four code-owner catalogue and community-policy test files. Focused package tests pass on the changed tree.
