---
category: Fixed
title: Application login no longer starts a sign-in for every file on a page
---
- **Subresource requests no longer start sign-ins.** An expired application login sends an image, script, style, media, font, frame content or data request to `401` without starting sign-in or using the sign-in limit. Only a top-level page navigation redirects to login, decided from `Sec-Fetch-Mode` and `Sec-Fetch-Dest` with an `Accept` fallback for clients that omit them.
- **Concurrent tabs keep separate sign-in flows.** Each flow has its own browser-bound state cookie, so several tabs signing in at the same time all succeed instead of replacing each other's state.
- **The sign-in limits stay unchanged and show the wait.** Peer, password and callback limits remain as strict as before. A limited visitor receives `429` with `Retry-After`, a message showing how long to wait and a **Try again** button.
