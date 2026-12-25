---
category: Security
title: Tighten-only policy saves keep working as the stored policy ages
---
- **A tighten-only key can keep saving a policy after the engine stops honoring part of its stored state.** The stored policy a tighten-only save is compared against is now resolved the way the engine reads it at save time, so a stored setting the engine has already stopped honoring neither blocks an unchanged or tightened save nor counts as one the policy already carries: dropping it is accepted, and re-adding it follows the rules for newly added settings, including the key's caps (#619).
- **The stored policy a tighten-only save is compared against resolves from the snapshots the policy itself carries.** A rule refresh on the save can only resolve the incoming side from the live library; the stored side always reads its own snapshots, so a refresh cannot change what the comparison accepts (#619).
