---
category: Added
title: Stable image tag for the newest final release
---
- **Final releases also publish the `stable` image tag.** `stable` points at the same multi-platform image as the newest final release, added in the same tag step without a rebuild. A release candidate never moves it, and neither does a patch for an older version when a newer final release exists; `latest` and version tags behave as before.
- **The installation, update and deployment guides explain the tag choice.** Use `stable` for most deployments, `latest` to follow development, or a version tag to stay put.
