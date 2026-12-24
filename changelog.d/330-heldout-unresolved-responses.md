---
category: Fixed
title: held-out efficacy responses that are neither block nor allow fail the run
---

- **A held-out response outside the block statuses (403/413/400) and the 2xx/3xx allows now counts as unresolved and fails the efficacy run.** Before, a 5xx under host load counted every attack in the affected sets as missed and every benign case as allowed while the run still passed. Unresolved cases are named per set in the RESULT line, the markdown report and a FAIL line before a non-zero exit; block and allow counts are unchanged for runs without them. The classification lives in a shared import-safe module (tests/efficacy_heldout_status.py) with a Python self-test and a Go wrapper in the `go test ./...` bar.
