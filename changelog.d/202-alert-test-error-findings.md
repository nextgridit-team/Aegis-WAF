---
category: Changed
title: Unchecked error findings cleared in five alert test files
---
- **Alert test files check their database, write, read and unmarshal errors.** The unchecked error findings in the five alert test files (alerts, feed stale, inspection saturation, management plaintext and flood capacity) now report the error at the call site: configuration version and alert count queries, delivery update statements, JSON unmarshals, cookie jar creation and request body reads are checked, receiver response writes go through the shared test write helper, and seven unused handler parameters are named `_`. Test-only change; no production code changes.
- **Evidence.** Measured with the strict profile and reporting caps disabled: at base `87fcc0aa` the five changed files carried 69 findings (errcheck 46, revive 23: unhandled-error 16, unused-parameter 7); at the commit carrying this change the same five files carry none, and the whole repository drops by the same 69 findings with no other file changed. Focused package tests pass on the changed tree, and the database-gated tests among them pass against a disposable PostgreSQL.
