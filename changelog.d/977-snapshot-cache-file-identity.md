---
category: Security
title: Snapshot cache path checks compare file identity
---
- **File identity comparison.** The startup check that keeps `SNAPSHOT_CACHE_FILE` away from the files that hold database and bootstrap secrets now compares the two sides as files on the filesystem as well, not only as resolved path text. The check covers the `*_FILE` settings and the first-start files in the configuration directory, both before and after those files exist, and unrelated cache paths in the same directories keep working as before.
