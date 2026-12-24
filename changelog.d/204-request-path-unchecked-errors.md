---
category: Changed
title: request-path rate state, bot MAC and ACME write handle their errors
---

- **Inspection error hygiene, second slice.** The remaining request-path unchecked errors state what happens to them: closing a retired shared rate-state Redis client logs a warning instead of silently dropping a close failure that can signal a leaked connection (the client is discarded either way, so nothing else changes); the ACME challenge response write surfaces a mid-write failure with a warning instead of discarding it; the bot-cookie HMAC write is checked with `hash.Hash`'s documented never-errors contract commented, so a contract change surfaces instead of silently altering every issued cookie MAC; and the endpoint-rate key probe scans only bodies that parse, with the strict decode that follows still the sole reporter of malformed JSON — the same accept/reject outcomes with the intent explicit. No functional behavior change; slice 2 of the #202 stage-4 lint burn-down (#204), after the inspection slice (#227).
