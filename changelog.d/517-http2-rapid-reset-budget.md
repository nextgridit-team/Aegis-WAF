---
category: Security
title: HTTP/2 rapid reset is bounded by a per-connection stream-reset budget
---
- **Each HTTP/2 connection allows 100 client `RST_STREAM` frames in a 10 s window.** Past the budget the framing guard closes the connection, with `GOAWAY` `ENHANCE_YOUR_CALM` (11) when the server is between frames, before the reset stream reaches the HTTP/2 server, so an opened-and-immediately-reset flood can no longer hold a connection open and burn CPU. Legitimate requests and occasional client cancellations are unaffected. The bound is listed in `docs/resource-limits.md` and the resource-exhaustion harness reports it for `conn.h2_rapid_reset`.
