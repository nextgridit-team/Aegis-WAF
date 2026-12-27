---
category: Fixed
title: Policy changes no longer retain compiled-engine pattern state
---
- **Repeated policy saves keep a flat heap.** Validating a policy save compiled a temporary managed-signature engine family whose Coraza memoized-pattern ownership was never released, retaining one owner entry per pattern per save (measured about 1.5 MiB over 100 saves and growing linearly). Validation compiles, curated-set checks and evicted engines now close every WAF in their family, releasing that ownership; policy changes no longer grow the live heap.
- **Release memory check.** `make memory-check` runs 960 policy changes over 12 rested rounds with a forced collection and fails when live heap grows more than 8 MiB between the first and the last rest. A focused test pins the validation-compile cleanup without a database, and the check exposes no profiling endpoint.
