---
category: Changed
title: The request explanation names the setting that would stop a watched false alarm
---
- **Watching requests now carry the same suggested setting as refused ones.** While an application's signature protection is in Observe, the request explanation (`POST /api/request-explanations`, MCP `explain_request` and simulation test payloads) adds `suggested_exception` in the exact scoped-exclusion input shape for the rules the managed layer recorded without blocking, naming the matched rules, the request path and the matched argument names (never values). A recorded request allowed while its application watched gets the same suggestion from its stored result.
- **No decision changes.** The suggestion is operator guidance only: nothing is changed until the scoped exclusion is saved, a request another layer blocked or challenged carries none, and a recorded blocked row whose stored result ran in Observe mode still carries none.
