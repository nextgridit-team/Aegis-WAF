---
category: Changed
title: Activity view is one module per view
---
- **Each activity view lives in its own file.** The audit and requests page is now composed by `web/src/activity.ts` from one module per view under `web/src/activity/`: the filter forms and URL hash state in `filters.ts`, the application requests list in `requests.ts`, the administrative audit list in `audit.ts` and saved searches in `saved-searches.ts`. Adding or changing one view no longer edits a single shared page; the request detail view was already its own module in `web/src/request-details.ts`.
- **No visible change.** The built dashboard renders the same page: the activity view DOM is byte-identical before and after the move across loaded, filtered, empty, saved-search, read-only and section-failure states, and no existing test changed.
