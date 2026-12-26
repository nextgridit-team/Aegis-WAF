---
category: Fixed
title: Quiet live summary names blocked attack attempts
---
- **Quiet summary names small attacks.** Below the status limits the live traffic summary's `status.state` and `status.code` stay `quiet`, but its `message` now names the blocked attack attempts, the addresses they came from and how many other requests from those addresses were answered, counting allowed and watched-only requests alike and naming the watched-only count in parentheses when some were watched, for example "6 attack attempts from 2 addresses were blocked; 5 other requests from them were answered (2 watched only)." "Nothing unusual" appears only when no request was blocked in the window; the wording is shared by `GET /api/live-traffic/summary`, MCP `get_attack_summary` and the Live page.
- **Tests and documentation.** Unit tests cover the quiet message shapes and the live-attack drill's requests, and an integration test pins the watched-only case; the management API area file is updated.
