---
category: Fixed
title: A recorded request's suggested exception names the request path again
---
- **Recorded suggestions carry their path prefix.** A blocked recorded request whose raw path was not captured now carries `path_prefix` in its `suggested_exception`, taken from the row's recorded path class up to its first bucketed or rewritten segment, so following the tuning playbook with the suggestion unchanged scopes the exclusion to that path instead of every path on the application. When the recorded path class names no literal leading segment, the suggestion is omitted rather than offered with parameters alone.
