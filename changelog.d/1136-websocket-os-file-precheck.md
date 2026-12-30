---
category: Security
title: WebSocket message pre-check sends system-file references to the full inspection
---
- **Message pre-check.** The cheap first check on client WebSocket text messages now treats the OS file path segments and file-reading command names that the bundled signature engine matches as worth a full engine pass, like the marks, words and sequences it already flagged. A message that carries one now runs the full managed-signature and custom-rule inspection in Observe and Block mode.
- **No settings change.** The per-socket full-check budget, the close decisions and every existing signal are unchanged; the pre-check only decides which messages reach them.
