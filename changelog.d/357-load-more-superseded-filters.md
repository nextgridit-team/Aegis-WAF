---
category: Fixed
title: activity Load more cannot land a superseded filter's page
---

- **A Load-more request that is still in flight when the investigation filters change is dropped on arrival.** Its rows belong to the previous filter (appending them mixed two datasets in one table) and its cursor would have sent the next Load more into the previous filter's sequence, silently overwriting the fresh page's cursor. Both the access and audit lists take the guard.
- **The browser suite that covers this is deterministic now.** It previously waited only for the second-page rows to disappear, which the shell repaint a filter change triggers ("Loading workspace…") also satisfies — the wait could pass before the fresh request was issued, failing the suite about one run in three. The suite now waits for the fresh page's own rows, and a new section holds a Load-more response until the overlapping filter change has rendered, then asserts the superseded response lands nowhere (no rows, no cursor, no follow-up request).
