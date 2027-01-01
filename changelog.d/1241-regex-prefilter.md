---
category: Added
title: A switch for the faster rule checks
---
- **Per-policy switch.** The faster inspection that v1.0.2 introduced can be turned off: set `managed_signatures.rx_prefilter` to `off` to compile the unfiltered engine. The setting is part of the shared-engine key, so policies that differ on it never share a compiled engine.
- **Detection unchanged.** The full attack, legitimate and held-out request sets produced the same decision, matched rules and score request by request with the setting on and off.
