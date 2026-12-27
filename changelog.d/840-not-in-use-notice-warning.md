---
category: Fixed
title: The Rules page shows the not-in-use activation notice as a warning
---
- **Activation answers match their look.** After "Observe" or "Enforce blocking" on a rule that an assigned policy replaces, the notice now uses the existing warning style (`.notice.warning`) instead of the green success style with its check mark. A rule that takes effect for every client keeps the green style. The notice stays a `status` message for screen readers, and the warning and success notices are visually distinct in light and dark mode.
- **Test.** A new fixture drives the production bundle against stubbed activation answers and checks the warning styling, the unchanged success styling, the `status` role and the layout at 1440 px and 390 px in both themes. It is run manually like the other notice fixtures: `BROWSER_EXECUTABLE=/opt/brave-bin/brave node tests/rule-activation-notice-ui.cjs`.