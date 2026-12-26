---
category: Changed
title: Race and integration tests finish well inside their time budget
---

- **Database tests share one prepared template.** Each database test copies a template database initialized once, so parallel tests no longer queue on the migration advisory lock and hit the product's 15-second statement timeout under load. The product's statement timeout and lock are unchanged, and a test still runs the real initialization with two replicas at once.
- **Policy saves reuse validated managed-signature configuration.** Policy validation memoizes successful compatibility checks by signature-set id, content digest and compile-relevant options without caching a compiled engine or changing live traffic, so tighten-only save tests no longer approach the simulation limit.
- **Race tests keep every test and concurrency coverage.** The GraphQL literal ordering matrix runs one full batch under the race detector and every ordering without it. Tests share one compiled engine family per engine key, the same key production uses, so a test keeps its own validated options and every case runs unchanged while the bundled engine compiles once; table-driven cases reuse one compiled runtime instead of compiling once per case. The complete generated matrices also run on every code change in the local full gate and in the `Complete matrix tests without race` GitHub job, alongside the PostgreSQL integration job, and the matrix checker refuses a race-detector branch moved into a helper or a package-level declaration. The race command uses a 25-minute Go timeout inside a 30-minute job budget, coherent with the measured suite time.
- **Upgrade note.** No operator action and no product behavior change; test databases now need permission to create and drop databases.
