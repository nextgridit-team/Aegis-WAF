---
category: Fixed
title: Dashboard basics are measured on every page, dialog and sign-in screen
---
- **Every dashboard page, dialog and sign-in screen is measured for the basics.** A new browser suite renders 30 views, 27 dialogs and 4 sign-in screens at 1440x900 and 390x844 in light and dark, and fails when any text is under 12 px, text contrast is under 4.5:1, stacked blocks or neighbouring buttons overlap, a page or dialog scrolls sideways, a view shows more than one main button, or keyboard focus lands without a visible ring. It covers the pages added since the first review: Cloudflare (including its Under Attack mode panel), application access, rules and suggestions, both Activity tabs, the application detail tabs, and the policy editor's WebSocket protection and hidden link controls.
- **A long field hint no longer widens its dialog.** The shared field component now wraps long unbroken hint text, so the Field declarations dialog fits the 390 px screen without sideways scrolling; its JSON example had forced the dialog 125 px wider than the viewport.
- **Evidence.** The new suite passes on the built bundle. With the hint wrap removed it fails on the Field declarations dialog in both themes, and the field component self-test pins the wrap rule.
