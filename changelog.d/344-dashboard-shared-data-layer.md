---
category: Changed
title: Dashboard reads share one store and reuse fresh data across pages
---
- **Shared read store.** Console reads go through an in-memory store keyed by request path and filters. Data younger than the 15-second revalidation window is reused when navigating between pages; concurrent reads of the same endpoint share one request; failed reads are never kept.
- **Saves show at once.** Any save or delete clears the store, and explicit Refresh or Retry controls read the gateway again. The Dashboard poll and the Live page always read fresh data.
- **Fewer requests.** Re-recording the six-job walk with the same fixtures reduces its API calls; no management API endpoint or response shape changed.
- **Browser coverage.** `tests/data-layer-ui.cjs` checks navigation reuse, poll revalidation, a saved object appearing at once, window expiry and filter key order; fixtures whose data changes outside the app reload for a fresh store.
