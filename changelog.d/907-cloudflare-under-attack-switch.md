---
category: Added
title: Emergency Under Attack switch for Cloudflare zones
---

- **Turn on Cloudflare's Under Attack mode for one zone by hand, with an end time.** The new Emergency switch on the Cloudflare page switches a chosen zone to Cloudflare's `under_attack` security level for 60 seconds to 24 hours, then restores the earlier security level. It warns that the whole zone, including every application and API client in it, is affected, and **Restore now** turns it off early. Aegis refuses a zone that Cloudflare already shows in Under Attack mode so it never guesses the level to restore, keeps at most 50 zones switched at once, and turning the switch on again replaces the end time while keeping the earlier level.
- **Repaired and retried.** While a switch is active Aegis repairs the zone back to Under Attack mode if it is changed by hand, and at the end time restores the stored level; a manual change made just before the restore is left alone. Cloudflare outages, rate limits and missing permissions are shown on the page and the stored switch is retried by the background worker; disconnecting restores every switch first and keeps the connection if that fails. The same operations are available through the management API and MCP with an audit entry.
- **Upgrade note.** The Cloudflare connection token now also needs Zone → Zone Settings → Edit for the emergency switch and for the connection test to pass again; blocklist and automatic blocks keep working on existing tokens meanwhile.
