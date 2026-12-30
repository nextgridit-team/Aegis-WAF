---
category: Added
title: Enforce one blocklist and allowlist at Aegis and Cloudflare's edge
---
- **Shared blocklist and allowlist.** Choose address groups to block or allow for the chosen applications. Aegis enforces the blocklist itself and sends the same entries to one Cloudflare IP list; an allowlist address wins over a block and is never sent to Cloudflare. "Only these addresses may enter" is a separate opt-in with a lockout warning. A preview shows the entries added and removed before saving.
- **Aegis creates and repairs only its own copy.** Aegis creates one IP list and one custom rule per selected zone, refuses clearly when the account already has a filter list it did not create, repairs hand changes on sync and keeps blocking when Cloudflare is unreachable. Disconnect removes only the list and rules Aegis created.
- **API and MCP.** `POST /api/cloudflare/blocklist/preview`, `PUT /api/cloudflare/blocklist` and `POST /api/cloudflare/blocklist/sync` use the usual Configuration scope, revision checks and audit entries.
