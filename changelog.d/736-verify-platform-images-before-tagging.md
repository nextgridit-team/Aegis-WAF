---
category: Fixed
title: Image tags are created only after both platform images are verified
---
- **The publish job now inspects each staged platform image before any tag is
  created.** For `linux/amd64` and `linux/arm64` it confirms the image reports
  the expected platform and the expected source revision, and a mismatch stops
  the run before the build, version or `latest` tag is pushed. The check of the
  finished index after publishing stays.
- **Upgrade note.** No operator action; nothing published, tagged or installed
  changes.
