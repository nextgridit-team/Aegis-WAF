---
category: Changed
title: Every empty dashboard list uses one helpful empty state
---
- **One shared empty state.** Every dashboard list renders the same empty-state card (web/src/empty-state.ts) naming what would appear there and the next step when there is one. The previous large card, dashed box and plain-line styles are gone, and empty lists no longer show only table headers or repeat the page's main button.
- **Empty and filtered lists read differently.** A list with no data says "Nothing yet"; a list where active filters hide every row says "No match for these filters" and points to widening or clearing the filters. Alerts, trigger rules, notification destinations, traffic evidence, rules, signature sets, sessions, applications (except the three-step first-application guide on an empty page), policies, address objects, activity tables, saved searches, proposals, suggestions, certificates and account lists all use it.
- **Covered by a browser suite.** A new browser test opens each list page with empty data and checks the shared empty state and the distinct empty versus filtered wording.
