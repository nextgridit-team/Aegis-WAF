---
category: Security
title: Snapshot cache path checks compare resolved file locations
---
- **Resolved path comparison.** The startup check that keeps `SNAPSHOT_CACHE_FILE` away from the files that hold database and bootstrap secrets now compares both sides at their real filesystem location, with symbolic links resolved. The check covers the `*_FILE` settings and the first-start files in the configuration directory, and it also applies when the named file does not exist yet, as on a first start. Unrelated cache paths reached through linked directories keep working as before.
