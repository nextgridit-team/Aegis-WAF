---
category: Fixed
title: Quiet live summary names blocked attack attempts
---
- **Quiet summary names small attacks.** Below the status limits the live traffic summary's `status.state` and `status.code` stay `quiet`, but its `message` now names the blocked attack attempts, the addresses they came from and how many other requests from those addresses were answered, for example "6 attack attempts from 2 addresses were blocked; 5 other requests from them were answered." "Nothing unusual" appears only when no request was blocked in the window; the wording is shared by `GET /api/live-traffic/summary`, MCP `get_attack_summary` and the Live page.
- **Tests and documentation.** Unit tests cover the quiet message shapes and the live-attack drill's requests; the management API area file is updated.
