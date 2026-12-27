---
category: Security
title: Stored time-limited exceptions keep loading after they end
---
- **Loading a stored configuration no longer depends on the current time.** A scoped exception whose end time has passed is carried by the configuration load the same way the engine already treats it — without effect — so refreshes, snapshot cache restores, canary snapshots and the protection status keep working, and a replica restarted on such a configuration becomes ready (#832).
- **Policy saves still bound newly written entries.** A newly added or re-dated scoped exception must still end in the future, within the same 30-day limit; an unchanged stored entry may be carried, and a rollback restores a stored revision as it was recorded (#832).
