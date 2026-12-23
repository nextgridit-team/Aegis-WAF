---
category: Added
title: Verified crawler identities (bot intelligence, stage 1)
---

- **Verified crawlers.** A policy's `bot_challenge.verified_crawler_mode` (off, the default / signal / allow) governs a new verified-crawler signal: a client claiming a known crawler's user agent (Googlebot, Bingbot, PetalBot) is verified against the vendor's published IP ranges and, within a rate-limited, time-boxed budget, forward-confirmed reverse DNS. In `allow` mode a verified crawler skips the bot challenge (the flood budget still shapes traffic, and the access log carries the verifying method); a claim that fails verification adds a +70 `spoofed_crawler` risk contribution.
- **Bounds and privacy.** Published ranges answer without DNS; reverse lookups are cached for 6 hours in a bounded IP-keyed cache (the documented retention — nothing else is stored), rate-limited to four per second per replica and time-boxed at 3 seconds; a failed or timed-out lookup is never verified. No cross-application profiling, nothing exported, and the mode is the operator control that turns the signal off.
- Session behaviour, endpoint sequences and Aegis-observed reputation follow in the filed stages.
