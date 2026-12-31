---
category: Fixed
title: An open row action menu stays open through a background refresh
---
- **The row action menu keeps its row, open state and focus across a background repaint.** A dashboard poll that lands while a row menu is open now reopens the same row's menu and returns focus to the item that had it, instead of closing the menu under the pointer and dropping focus to the page. At a narrow width, when the repaint moves the row's action button off-screen, the menu stays closed instead of floating over rows it does not act on, and a menu the visitor closed stays closed. A background refresh also waits while any dialog is open.
