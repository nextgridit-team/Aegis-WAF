---
category: Fixed
title: The installer starts an existing installation that is not running
---
- **Second run after a failed first start.** When the Docker installation exists but the app container is not running, `install.sh` starts Aegis again with the existing `compose.yaml`, `.env` and `secrets/` instead of reporting that nothing was changed, and exits with the start diagnostics when it still cannot start. A running installation is still left untouched, and `--dry-run` reports what it would do without starting anything.
- **Guides updated.** The getting-started guide describes the stopped-installation restart, and the installer self-tests cover a failed first start followed by a second run, a failing restart and the dry-run path.
