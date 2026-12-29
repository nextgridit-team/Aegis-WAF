---
category: Added
title: Connect Cloudflare to prepare edge blocking
---
- **Cloudflare connection page.** Enter a separate Cloudflare API token, see the exact permissions it needs with a link to create it, test the token, and read a clear explanation for an expired, disabled or under-permissioned token. The token is stored encrypted with the external key, re-sealed by key rotation and never returned by a read API.
- **Choose proxied applications.** Every application is listed with its Cloudflare status; applications that are not proxied by Cloudflare (or sit in a zone the token cannot read) are marked and cannot be chosen because blocks there would have no effect.
- **Read-only at Cloudflare.** Testing and saving call only Cloudflare read endpoints and create, change or delete nothing there. Disconnect removes the stored token and application selection locally and makes no Cloudflare request. A certificate DNS-01 token is never reused silently.
- **API and MCP.** `GET`, `PUT` and `DELETE /api/cloudflare` plus `POST /api/cloudflare/test` use the normal permissions and audit entries, with revision checks against stale saves and disconnects.
