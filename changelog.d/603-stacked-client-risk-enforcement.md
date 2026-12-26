---
category: Security
title: Stacked policies keep client risk enforcement
---
- **Stacked policies keep client risk enforcement.** A client scope that stacks several policies enforces the client risk tier ladder when a contributing policy in Block mode enforces it. A member in Observe or Off mode contributes its scoring settings — weights, thresholds, half-life, block duration and escalation — like every enabling member, but never raises the scope to enforcing: the ladder stays observe until a Block member enforces it.
