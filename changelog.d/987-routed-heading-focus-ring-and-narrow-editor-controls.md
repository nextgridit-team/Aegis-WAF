---
category: Fixed
title: Routed page headings keep the focus ring; editor controls stay readable at narrow widths
---

- **The request-details and policy-editor headings now render the shared focus ring.** Moving focus to the new page heading on route change showed the browser's default thin outline instead of `--focus-ring`; the heading focus target joins the `:focus-visible` surfaces that already render the token ring, in both themes.
- **Policy editor selects end clipped values with an ellipsis.** At 390 px the Match and Scope values ("Prefix · /login also covers /login/step", "Per client · each client IP gets this budget") cut off mid-word at the control edge; the closed value now ends with an ellipsis, and the open option list still shows full text.
- **The section stepper shows its scroll affordance.** At small widths the numbered stepper scrolls sideways; a right-edge fade now marks that more sections follow, in both themes.