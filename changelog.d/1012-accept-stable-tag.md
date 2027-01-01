---
category: Changed
title: The installer accepts the stable tag and follows the newest finished release
---
- **`--version stable` installs the newest finished release.** The installer reads the GitHub releases list, picks the highest final `v<major>.<minor>.<patch>` release that is published and neither a draft nor a pre-release, downloads the files from that release tag, keeps the `stable` image tag and names the release in the dry-run plan. When no finished release exists it stops before creating or downloading anything.
- **The default stays `latest`.** The installer never switches its default to `stable`; `--version stable` is the explicit choice, and it stops with a reason when the release list cannot be read or no finished release exists. A version tag stays on that version.
- **A finished release without automatic HTTPS installs on localhost.** A release such as `v1.0.0`, or a `stable` tag pointing to one, installs with the dashboard on `http://localhost` for this computer only and prints one sentence with the tunnel command; `--local-only` still works for every release.
- **A later `stable` run changes nothing.** An existing installation is reported unchanged before the release list is read.
- **Guides updated.** The getting-started and README instructions now say which installer options work with `v1.0.0`, and the self-tests cover stable selection, no finished release, the default staying `latest`, the local-only older release and a second stable run.
