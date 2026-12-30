---
category: Changed
title: Console tables use compact rows, quiet row menus and clickable request rows
---
- **One shared table component** draws every console table with 44 px one-line rows and 12 px column headers, right-aligned numeric and action columns, and a visible scroll hint when a table is wider than its frame at phone width.
- **Quiet row actions.** Each row shows at most one action; the rest live in a row menu, and Delete asks before acting.
- **Request rows open themselves.** Clicking anywhere on a request row, or pressing Enter or Space while it is focused, opens the request page. Dashboard, application and Activity request lists show the HTTP method and a bounded path that shortens with an ellipsis when long. The dashboard and regional recent-request API entries now include the recorded `path_class`.
