---
category: Changed
title: Race test parts are rebalanced and warn before their time limit
---
- **Race test parts stay balanced and report their time.** The heaviest tests in the four race-enabled PostgreSQL parts are pinned again from freshly measured per-test times, so the parts carry about the same work and no part reaches the Go timeout while another finishes early. Each part runs `go test -race -json`, prints every test's elapsed time, prints its own total against the Go timeout, and adds a warning to the GitHub job summary from 80 percent of the limit on while the part is still running. Every test runs exactly once; no test is removed, skipped or shortened.
- **Upgrade note.** No operator action; the check name and workflow permissions are unchanged.
