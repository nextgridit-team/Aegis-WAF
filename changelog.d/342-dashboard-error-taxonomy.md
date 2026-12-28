---
category: Changed
title: Dashboard failures are classified and shown inline with a retry
---
- **Three failure states with honest copy.** A gateway that cannot be reached (network failure, timeout or 5xx) is shown as *Gateway unreachable*; a section the API refused is shown as *Section unavailable*; a dashboard fault while loading or drawing a section is shown as *Section could not be displayed*. Raw exception text is never rendered; the details stay in the browser console.
- **Section errors no longer replace the page.** Dashboard panels, Alerts, System, Account, Activity, Agent access, Application access, Address objects, Signature sets, Rules, Traffic, Policies, Proposals and the Applications detail sections load and draw independently. A failing section shows an inline error with a Retry button while the other sections keep working.
- **Page-level fallback only for gateway unreachability.** *Workspace unavailable* appears only when the workspace request cannot reach the gateway, and the header connection label agrees (*Gateway unreachable*). The header follows the outcome of the latest request instead of staying green through failures.
- **Loading and empty states.** Data-bearing sections show a skeleton loading state while their first request is in flight, and keep their existing empty states.
- **Browser coverage.** `tests/dashboard-errors-ui.cjs` stubs route aborts, 5xx, refusals and malformed responses per component and asserts the states, Retry, header agreement and absence of raw exception text.
