---
category: Fixed
title: Dashboard shows server messages written for the operator
---
- **Operator-facing server sentences appear again on 5xx answers.** The management API marks error responses carrying a sentence Aegis wrote for the operator (`operator_message: true`), and the dashboard shows that sentence on any status, including the public IP detection 503.
- **Proxy and internal failure text stays hidden.** An unmarked 5xx response, such as a proxy error page or an unexpected internal failure, still shows the general failure copy.
- **Both cases are pinned.** A Go test checks the marker on an operator error and its absence on an internal failure; the dashboard errors browser suite checks a marked 503 message is shown and an unmarked 503 keeps the general copy.
