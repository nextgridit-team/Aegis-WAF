---
category: Added
title: Check before updating: show what an update changes in this installation
---
- **New pre-update check.** The image has an `aegis-waf update-check` command that reads the existing database in a read-only transaction and then tries the start-up path (database steps, the first community rule sync and the configuration load) in one transaction that is always rolled back, holding the migration lock a start takes. It reports in plain words the pending database steps and expected time, every policy whose rules or settings change with before and after, settings this build no longer knows, a PostgreSQL version that is too old, and missing rights or free space, then ends with `fine`, `look at this first` or `do not update` and exit code `0`, `1`, `2` or `3` when the check could not run. It prints no secrets, addresses or host names, and restores any sequences the trial advanced after the rollback.
- **Guide and installer.** The update guide starts with the check, and an existing Docker installation's installer output offers it before the update command.
- **Tests.** Fixtures from v1.0.2 (schema 49) and v1.1 cover an ordinary installation, a policy that would change and a broken reference, and assert the database is the same before and after the check.
