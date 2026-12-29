---
category: Changed
title: The dashboard text walk visits the routed request-details page
---
- **The text walk now covers `#requests/<id>`.** Since the request-details view became a routed page, its data-driven text sat outside the regression guard the dashboard text walk added: the walk followed the routed policy editor but never opened a request's details. The walk now deep-links to a request-details view with a recorded-request fixture and runs the same audit as every other page — text at 12 px or more, controls at normal weight, placeholders lighter at 4.5:1, monospace only in its places — in light and dark at 1440 and 390 px.
- **Evidence.** The walk passes against the built dashboard bundle with the request-details view audited in both themes and both viewports; the page-count floor rose by the four added view audits. No product code changed.