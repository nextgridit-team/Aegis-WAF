---
category: Changed
title: Release notes and guides say that verifying a release image needs cosign 3
---

- **Verification needs cosign 3.** The release workflow signs images with cosign 3, and cosign 2.x answers `no signatures found` for a signed image because it does not read the signature format cosign 3 writes. The release notes and the deployment and image-build guides now state the required version and that the message does not mean a release is unsigned; the release-notes test covers the sentence.