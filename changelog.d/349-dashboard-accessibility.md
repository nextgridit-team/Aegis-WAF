---
category: Changed
title: Dashboard accessibility audited to WCAG 2.2 AA
---
- **Accessibility is verified in CI.** A new accessibility browser suite walks the dashboard views at 1440 and 390 px in light and dark themes with `axe-core` (no serious or critical violations) and records a contrast audit: every text clears its WCAG contrast threshold, text is at least 12 px, and non-text control, chart and focus-ring contrast is at least 3:1 in both themes. A second suite completes the six operator jobs with the keyboard only, asserting the shared focus ring is visible and the focused control is not obscured.
- **Target sizes, mobile navigation and table cells follow the same target.** Standalone links, summaries, checkbox labels and form controls are at least 24 px; the mobile menu moves focus into the drawer, exposes every destination and returns focus on Escape; and the Recent requests client cell renders its notes inline on one line instead of a vertical stack. Control borders use the stronger border token so they clear 3:1 against their surfaces.
