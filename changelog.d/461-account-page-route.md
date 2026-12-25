---
category: Fixed
title: The Account link opens the Account page and unknown addresses open the Dashboard
---

- **The Account page is reachable from the sidebar again.** The page router did not accept `#account`, so the link fell through to the Certificates list and the password, two-factor and session settings could not be opened. `#account` now opens the Account page, marks its sidebar entry as current and sets the page title and breadcrumb.
- **An unknown address and the logo open the Dashboard.** An unrecognised hash opened Certificates; it now opens the Dashboard. Both the workspace logo and the sign-in page logo linked to Certificates and now link to the Dashboard.
- **Every sidebar link is covered by a browser fixture.** The new `tests/sidebar-routes-ui.cjs` suite (CI suite `sidebar-routes`) follows every link in the main navigation and checks its heading, current marker, page title and breadcrumb, then checks that an unknown address and both logos open the Dashboard.
