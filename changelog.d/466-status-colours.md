---
category: Changed
title: One shared status component with the same meaning on every page
---
- **One status component and meanings table.** Protection states, policy modes and request outcomes now come from `web/src/status.ts` and one `.status` style in `web/src/style.css`, with the outcomes, meanings, colours, icons and text documented in [design](docs/design.md#status-meanings). Every status carries an icon and text as well as its colour, so colour is never the only signal.
- **Same outcome everywhere.** Allowed is green on the Dashboard, Applications and the Live page; Flagged · allowed is amber; Blocked is red; verification outcomes are blue. Policy modes (Off, Observe, Block) use neutral square chips that differ from outcome pills and look the same on Applications, Policies and the policy editor summary strip.
- **Upstream failures are visible.** Request lists and the Live log mark an allowed request whose upstream returned 5xx as Upstream error (or Gateway error) instead of Allowed. Dashboard, regional and Live event payloads now carry the recorded response source and bot decision needed for the same classification.
- **Request detail heading matches the outcome.** The request dialog opens with a status panel matching the recorded outcome, so a refused request no longer opens with a green panel.
- **Contrast and the map.** Status text clears 4.5:1 in light and dark themes. On the Live page the map and legend use the same success and danger colours for Allowed and Blocked traffic, and map arcs are drawn at a contrast that clears 3:1 against the map background.
- **Browser suite.** `tests/status-colours-ui.cjs` renders the built bundle with fixture data at 1440 and 390 px in both themes, checking the shared component on Dashboard, Applications, Policies, the policy editor and request details, comparing colours across pages, and asserting 4.5:1 contrast and no sideways page scroll.
