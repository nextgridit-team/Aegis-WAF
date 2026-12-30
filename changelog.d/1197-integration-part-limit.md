---
category: Changed
title: Integration test parts may run for 15 minutes
---
- **The four parts of the PostgreSQL integration and race checks may run for 15 minutes instead of 12.** Part 1 reached the old limit without a failing test and stopped changes in the merge queue. Every test still runs.
