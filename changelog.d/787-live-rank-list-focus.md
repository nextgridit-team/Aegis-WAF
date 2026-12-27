---
category: Fixed
title: Live page keeps keyboard focus on the ranked lists across updates
---
- **Keyboard focus stays on the ranked list control.** When the page refreshes, focus remains on the row or Show more/Show fewer control the user activated instead of dropping to the page.
- **Browser suite timing waits.** The Live page browser suite waits with a bounded deadline for theme transitions, matching API requests, list focus and the thousand-requests usability check, so a slow host slows the test instead of failing it. It also checks that keyboard focus survives a ranked-list update.
