---
category: Fixed
title: A row menu entry stays reachable through a dashboard refresh on a phone
---
- **A background refresh keeps the open row menu and the table's sideways scroll in place.** The Rules and Traffic workspace views no longer replace their table with a loading placeholder while a refresh re-reads the data, and every page's table frames return to their sideways scroll after a repaint, so the row action button a person tapped stays on screen at 390 px. The open menu is reopened on the same row with its focus, and tapping its entry opens the dialog during and after a refresh.
