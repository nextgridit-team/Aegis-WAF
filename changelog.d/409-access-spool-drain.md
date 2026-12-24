---
category: Fixed
title: the access spool drains past a deleted sealed segment
---

- **A record appended after kill-recovery is returned by the next read again.** Consuming the last record of a sealed segment unlinked the segment while the drain cursor still pointed at it; the next read resolved the cursor against a segment that no longer existed and reported the spool drained, so records in later segments — and everything appended after the restart on the same handle — never reached the database. `TestAccessSpoolKillRecovery` hit this once the child process had written enough to rotate, and the failure surfaced as an empty read for the post-recovery append. Unlinking the drained segment now moves the cursor to the next segment and the drain continues; deleting drained segments is unchanged.
- **The pending-events counter is restored on recovery.** The counter started at zero after a restart while the on-disk records were the replay backlog, so status reported 0 pending events with a full spool waiting, and the counter drifted negative as the replay drain consumed records. Opening the spool now sums the readable records' event counts, stopping at the first torn or corrupt record exactly where the drain's repair stops, so consume and repair subtract from a counter that holds those events.
