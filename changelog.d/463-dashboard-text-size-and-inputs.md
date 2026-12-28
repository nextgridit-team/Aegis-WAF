---
category: Fixed
title: Dashboard text stays at 12 px or more and inputs use normal weight
---
- **Nothing renders below 12 px.** Every dashboard page, the shared sidebar, topbar and footer, and the authority cards use the type scale (12 to 28 px). The policy and address description boxes use the sans stack, while monospace is kept for addresses, IDs, paths and code: JSON, PEM and CIDR text areas carry the `mono` class.
- **Form controls read as empty until filled.** Inputs, selects and text areas use normal weight at 15 px (18 px on narrow layouts); placeholders use the muted tone at full opacity, clearing 4.5:1 in both themes and staying lighter than entered values.
- **Browser and stylesheet checks.** `tests/dashboard-text-ui.cjs` (CI suite `dashboard-text`) walks every page in light and dark at 1440 and 390 px and fails on text below 12 px, a control whose weight is not normal or size below 14 px, a placeholder that misses 4.5:1 or is not lighter than the value, monospace outside its places, or a CIDR or JSON text area that is not monospace, including the shared footer and authority cards. `tests/dashboard-text_test.py`, run by `go test ./...`, guards the same stylesheet rules.
