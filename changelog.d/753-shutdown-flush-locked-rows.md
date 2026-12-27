---
category: Fixed
title: The last audit and access entries are written to the output on shutdown
---

- **A clean stop no longer drops the final committed records.** The shutdown flush drains committed audit and access rows to the output within its deadline. Previously a row still locked by a background export that was being cancelled at the moment of shutdown was silently skipped by the flush's `FOR UPDATE SKIP LOCKED` query, so the flush read an empty batch as "drained" and returned success while the last entry stayed unwritten until the next start.
- **The flush now confirms the drain instead of trusting a short batch.** After a batch comes up short, the flush counts the records still pending on the partial `stdout_pending` indexes and retries within the shutdown deadline until they are written. If records remain locked when the deadline expires, the flush reports the deadline and leaves them pending for the next start rather than claiming a drain that never happened. No record is written twice in the normal case.