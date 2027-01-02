---
category: Added
title: Test harnesses give every Docker network its own private address range
---
- **Test harnesses no longer fail on a host whose Docker address pools are used up.** Each harness that starts a Compose project or creates a network picks a free private /24, passes it in a small Compose override file, and retries another range when Docker reports an overlap. The shipped Compose files are unchanged.
- **Cleanup removes only what the run itself created.** A project's containers, networks and volumes are removed at the end of a run, on failure and on interruption, and only the ones whose Compose ownership labels place them inside that run's own directory, so an installation on the same host that uses the documented default folder name is left alone.
