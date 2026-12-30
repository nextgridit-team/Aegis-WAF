---
category: Changed
title: Split snapshot building out of app.go into registered section builders
---
- **Snapshot building lives in its own files.** `app.go` no longer builds the snapshot: `snapshot_build.go` runs one section builder per area in a fixed order, and each area registers its builder from `init` in its own file, so a new snapshot section adds its own file and touches no shared list. Certificate loading lives in `snapshot_certificates.go` and application route building in `snapshot_sites.go`. The move is pure: every loader is unchanged and the snapshot and API tests pass without modification.
