---
category: Fixed
title: Policy editor tunes the trap-path and canary-trip client-risk weights
---

- **The Client risk scoring section now offers all seven signal weights the scorer accumulates.** Deception trap paths (default 8) and canary-credential trips (default 100) sit beside the original five with the same 0–100 bounds and layout, so an operator can tune or zero them per policy from the dashboard; a zero weight round-trips as a disabled signal and a saved custom weight is restored on reload. The section's help text names all seven signal classes.
