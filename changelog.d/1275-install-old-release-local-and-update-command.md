---
category: Fixed
title: The installer installs older releases on this computer and shows one update command
---
- **A release without automatic HTTPS installs instead of stopping.** `--version stable` and a version tag such as `v1.0.0` whose release does not document `MANAGEMENT_TLS=auto` install with the dashboard on this computer only over plain HTTP; one sentence names the version and gives the `ssh -L` tunnel command to open it from another computer, with no error. `--local-only` still works for every release.
- **The default stays `latest`.** The installer no longer looks up the newest finished release or switches its default to `stable`, and the script comment and guide sentence that announced that switch are gone.
- **One command updates the installation.** The end of a Docker install, the already-installed message and the getting-started guide show `docker compose up -d --pull always --no-deps --wait app`, which pulls the newest build of the image tag in `.env` and starts it without touching the keys, settings or database. The closing lines now put the dashboard address, setup code and next step last, and a Linux computer with a desktop environment or an installed browser is no longer told it has no web browser.
- **Tests.** The installer self-tests cover `stable` and a version tag with and without automatic HTTPS, the default staying `latest`, the closing lines, the desktop and headless browser notices, and the printed update command moving an older `latest` build to the current one while the installation files stay unchanged.
