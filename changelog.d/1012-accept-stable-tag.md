---
category: Changed
title: The installer accepts the stable tag and follows the newest finished release
---
- **`--version stable` installs the newest finished release.** The installer reads the GitHub releases list, picks the highest final `v<major>.<minor>.<patch>` release that is published and neither a draft nor a pre-release, downloads the files from that release tag, keeps the `stable` image tag and names the release in the dry-run plan. When no finished release exists it stops before creating or downloading anything.
- **The default follows the same rule.** It stays `latest` while the newest finished release does not document `MANAGEMENT_TLS=auto`, and becomes `stable` once one does. If the release list cannot be read, the default installs `latest` with a warning and an explicit `stable` request stops with the reason.
- **A finished release without automatic HTTPS keeps the existing message.** A release such as `v1.0.0` is refused unless `--local-only` is given, and the message names the release and `--local-only`.
- **A later `stable` run changes nothing.** An existing installation is reported unchanged before the release list is read.
- **Guides updated.** The getting-started and README instructions now say which installer options work with `v1.0.0`, and the self-tests cover stable selection, no finished release, both default states, the old-release message and a second stable run.
