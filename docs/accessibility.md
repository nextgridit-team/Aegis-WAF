# Accessibility audit

The dashboard targets WCAG 2.2 AA and is checked by two browser suites against
the built production bundle (`internal/app/assets`) with synthetic management
API fixtures using reserved documentation names and addresses.

- `tests/accessibility-ui.cjs` walks 23 dashboard views, including the four
  addressed application views (Connection, Field declarations, Protection and
  Recent traffic), at 1440 and 390 px in light and dark themes. It runs
  `axe-core` 4.10.2 with the WCAG 2.0, 2.1 and 2.2 A and AA rule tags and
  fails on any serious or critical violation. The same walk records the
  contrast and target-size audit in `$BROWSER_ARTIFACT_DIR/contrast-audit.json`
  (default `/tmp/aegis-accessibility-ui/contrast-audit.json`).
- `tests/keyboard-flows-ui.cjs` completes the six operator jobs with Tab,
  Shift+Tab, typing, Enter and Escape only. Every focused control must show
  the shared focus ring, stay inside the viewport and not be covered by another
  element.

## Recorded audit

Measured on 2026-12-29 over the walked views and the add-application dialog:

| Check | Light | Dark | Requirement |
| --- | --- | --- | --- |
| Text contrast, minimum | 4.59:1 | 5.69:1 | 4.5:1 (3:1 for large text) |
| Non-text UI contrast, minimum | 3.11:1 | 3.77:1 | 3:1 |
| Text size, minimum | 12 px | 12 px | 12 px |
| Click targets, minimum | 24 px | 24 px | 24 px |
| `axe-core` serious/critical violations | 0 | 0 | 0 |

The text audit covers every visible text node against its composited
background. The non-text audit covers form-control borders, button borders,
chart lines, the focus ring (`--accent`) and the control border token
(`--line-strong`) against the three surfaces. Inline links inside a sentence
keep the WCAG 2.5.8 inline exception; every standalone link, button, summary,
checkbox label, tab and menu item is at least 24 px tall. The policy editor's
save bar is sticky, so the document reserves bottom scroll padding
(`--save-bar-clearance`) that clears the tallest wrapped bar at every width and
the focused control is never scrolled underneath it; the accessibility suite
asserts that geometry on the policy editor at 1440 and 390 px.

## Keyboard flows

1. Create an application from Applications, keep the Observe baseline policy,
   save, and open the new application's Protection tab to see its assigned
   policy.
2. Open a blocked request's details from Dashboard → Recent requests and read
   the decision, managed signature matches and retained evidence.
3. From Request #31 choose Draft exception, scope the seeded rule to
   `/search`, save the policy, choose Save in Block mode in the Observe-first
   dialog, and return to the request with focus restored.
4. Check the Office VPN address object, open the policy's Access & location
   section, and see the default external policy and the internal
   `192.0.2.0/24` scope on the Portal application's Protection tab.
5. Approve an agent change proposal on Proposals, read the Agent audit row,
   restore policy version 11 from History and choose Restore version in the
   confirmation dialog, and read the Agent access key list.
6. Check the Dashboard protection health, expand Per-replica resources, open
   System and read Rate-limit state, Logs & retention and Prometheus metrics,
   then toggle the theme.

## Mobile navigation and tables

At 390 px the menu button (`Open menu`) opens the full navigation drawer, moves
focus to the first destination, exposes all 16 destinations as 24 px or taller
targets reachable with Tab, and returns focus to the menu button when Escape or
a destination closes it. The Recent requests client cell keeps its notes inline
in a single `nowrap` wrapper (`recent-client`) so the phone view does not stack
the client cell into a tall multi-line column; the table stays in its labelled,
focusable horizontal scroll region.

## Running the suites

```sh
make dashboard
BROWSER_EXECUTABLE=/path/to/chromium python3 tests/browser_suites.py run accessibility keyboard-flows
```

Both suites are discovered by `tests/browser_suites.py` and run in CI with the
other `*-ui.cjs` suites.
