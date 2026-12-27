---
category: Changed
title: Default-branch builds skip the test suites the merge queue already passed for the same commit
---
- **A push to `main` no longer repeats both test suites the merge queue just ran.** The build
  skips `PostgreSQL integration and race checks` and `Complete matrix tests without race` only
  when a run of the **PR integration** workflow started by `merge_group` passed that exact
  commit; each suite is decided on its own, and a skipped, cancelled, missing, unfinished,
  incomplete or unreadable answer runs the suite again. A separate job that holds only
  `actions: read` reads the runs. Releases, the nightly build and manual runs keep every check,
  and the run summary names the merge-queue run each skipped suite relies on.
- **Upgrade note.** No operator action; nothing published, tagged or installed changes.
