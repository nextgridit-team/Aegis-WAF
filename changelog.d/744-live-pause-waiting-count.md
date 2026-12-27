---
category: Fixed
title: Live page waiting count survives a range change during a pause
---
- **The paused count no longer freezes or double-counts.** Pausing right after changing the range, or changing the range, a filter or the search while the Live page is paused, keeps the "Paused, N waiting" figure correct. A reset during a pause restarts the paused poll, and its first tick marks the feed it fetched as the baseline, so the figure counts only the requests that arrive from that moment instead of freezing at the old value or recounting the whole feed as waiting, also when the reset clears or widens a filter.
- **One poll timer at a time.** The live poll's held-pointer fast retry no longer leaves a second timer that `clearTimeout` can never cancel, and resuming from a pause cancels the paused poll's pending timer before the live poll starts, so a pause/resume/pause cycle can no longer leave two paused polls running and asking for the feed twice a second.
- **Tests.** The Live page suite changes the range and clears a filter while paused and checks the waiting count stays far below the stale feed size and keeps climbing; it fails against the previous behaviour.
