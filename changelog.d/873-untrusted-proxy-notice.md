---
category: Added
title: Application protection status reports an untrusted proxy in front of it
---
- **Untrusted proxy notice.** A request that carries `X-Forwarded-For`, `X-Real-IP` or `CF-Connecting-IP` while its transport peer is not one of the application's trusted proxies records the `client_header_untrusted` access-row signal. When the newest up to 1,000 access rows of the last 15 minutes hold at least 20 requests from at most five source addresses and more than half of them carry that signal, the application's `protection_status` gains an `untrusted_proxy` object with `reason`, `hint`, `window_minutes`, `requests`, `source_addresses` and `client_header_requests`. It names counts only, never the addresses, and appears on `GET /api/sites`, `list_applications`, the dashboard application statuses and the protection status a policy save returns.
- **Why it matters.** Until the proxy addresses are added to `trusted_proxies` with the header they set, logs, country rules and flood limits see the proxy address, not the visitor.
- **Unchanged answers.** Existing `protection_status` fields and access rows keep their names and meaning; an application without such traffic carries no `untrusted_proxy` field.
