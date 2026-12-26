---
category: Changed
title: One Live traffic page with status, map, applications, trend and log
---
- **Status first.** The Live page now opens with the server's plain-language status, its advice and one filter button per incident, followed by four live figures. Every figure, status, label and advice comes from the shared live traffic summary; the page counts nothing itself.
- **One filter for everything.** The search field and the removable filter chips narrow the world map, applications, trend chart, ranked lists and request log together. Escape clears filters and `/` moves to the search field.
- **Map, applications, trend and lists.** The world map uses the Natural Earth projection of the bundled shapes without Antarctica, shades countries, marks the attack source, shows your network as its own circle and draws moving requests from a capped sample. Applications show status, 30-minute trend, let-in and blocked counts, idle applications folded away and a separate row for requests that matched no application. The half-minute trend chart and the who-and-what lists complete the page.
- **Simple, Analyst, Pause and Wall view.** Simple gives the log in plain sentences; Analyst adds results, clients, locations, path class, rules, the full table, summary copying and CSV copying that neutralises spreadsheet formulas. Pause freezes the page and counts waiting requests. Wall view fills the screen and Escape leaves it.
- **Log details.** The bounded event tail now carries the recorded path class, the server's block kind and name, matched rule ids, result and observed state. The log shows that path class and never a query string, keeps an open row open, links to retained request details, and holds still while someone is reading.
- **Ranked lists.** The where-from, what-was-tried, stopped-addresses and rules lists open past their first six rows on request, so every entry the summary sends is reachable from the keyboard.
- **Selected application and unmatched traffic.** `site_id=0` on the live summary and the event tail selects requests that matched no application, so the "No matching application" row filters like any other. A caller limited to some applications is refused `site_id=0`.
- **Removed parts.** The separate world-map view and the Live traffic flow panel, their scripts, styles and fixture are removed; the Live page replaces them.
