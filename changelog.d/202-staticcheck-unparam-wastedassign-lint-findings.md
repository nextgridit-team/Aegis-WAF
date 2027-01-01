---
category: Changed
title: Remaining staticcheck, unparam, wastedassign and argument-limit findings clear in the application access, GraphQL and WebSocket code
---
- **HTTP statuses use the standard constants.** The application access gate now passes `http.StatusServiceUnavailable` and `http.StatusMethodNotAllowed` instead of numeric literals, keeping the same response statuses.
- **The application page renderer takes one content struct.** Its eight positional parameters, including an always-200 status, become a small `applicationPageContent` value and the four call sites are updated.
- **Unused results and redundant code are removed without behavior change.** The GraphQL argument path drops a redundant type assertion and the parser's name step no longer returns an unread string; the GraphQL string reader uses a tagged switch; the JSON string reader returns only its decoded text at both call sites; and the WebSocket candidate builder drops its unused JSON-text result at both call sites.
- **Evidence.** At the commit carrying this change, the strict profile reports none of the findings this slice clears in the seven changed files: 13 findings are removed there (6 staticcheck, 4 unparam, 2 wastedassign and 1 revive argument-limit) from the 38 those files carried before; the remaining 25 (18 cyclop, 4 funlen, 3 revive) stay for later parts. Whole-repository findings move from 1,616 to 1,603 with no other file changing its findings. Focused package tests pass on the changed tree.
