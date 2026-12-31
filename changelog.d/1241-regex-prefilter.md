---
category: Changed
title: Faster rule checks with Coraza's regex pre-filter
---
- **Regex literal pre-filter on by default.** Managed signatures now compile with Coraza's `SecRxPreFilter On`, which skips an `@rx` evaluation only when the value lacks a literal the pattern requires or is shorter than its minimum match length, and runs the full regex for every value that might match.
- **Per-policy switch.** Set `managed_signatures.rx_prefilter` to `off` to compile the unfiltered engine; the setting is part of the shared-engine key, so policies that differ on it never share a compiled engine.
- **Detection unchanged.** The full attack, legitimate and held-out request sets produced the same decision, matched rules and score request by request with the setting on and off, and the fuzz test checks that the enabled pre-filter never misses what the unfiltered engine matches.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Engine build time and memory rise modestly when a policy's engine compiles; set `rx_prefilter` to `off` to restore the previous build cost.
