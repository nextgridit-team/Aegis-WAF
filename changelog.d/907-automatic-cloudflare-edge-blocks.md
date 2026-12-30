---
category: Added
title: Cloudflare automatic edge blocks during an attack
---

- **Automatic blocks now reach Cloudflare's edge.** A new Automatic blocks mode on the Cloudflare connection is off by default, with a watch mode that records what would have been sent without sending it and an on mode that adds real Block-mode flood, temporary block and high client-risk refusals to the Aegis Cloudflare list until their end time. Observe-only matches, challenge tiers and the application-wide rate limit never create an entry.
- **Bounded and filtered.** Every automatic entry has an end time (at most 24 hours), at most 60 new entries are added per hour and 1000 are kept at once, manual list entries take precedence when the shared list is near its 10000-entry limit, and entries never include private, special-purpose or Cloudflare addresses, the owner's addresses, trusted proxies and exemptions, policy allowlists or the shared allowlist. Nothing is recorded unless the application resolves the visitor from a configured trusted proxy with the `CF-Connecting-IP` header, so a forged header cannot get someone else blocked and a deployment without Cloudflare as a trusted proxy sends nothing. Switching the mode off removes the entries, switching to watch removes sent entries from Cloudflare, and outages leave the local entries in place and are retried.
