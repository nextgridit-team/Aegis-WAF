---
category: Added
title: WebSocket message blocking
---
- **Block closes on a harmful message.** In Block a client text message is held until its inspection finishes (up to 5 seconds and twice the message-size limit plus 4 KiB of held frame bytes) so no part of a failing message reaches the upstream. A managed-signature or custom-rule match closes the socket with close code 1008, marks the access row blocked and adds the `websocket_message_blocked` signal; Observe keeps recording `websocket_message_would_block` without closing.
- **Inspection failures fail closed in Block.** An exhausted per-socket full-check budget closes with 1008, an inspection-bound hit with 1009, an unavailable or erroring signature engine with 1011, and an incomplete or over-bound held message with 1008; each is counted as unchecked and recorded with its signal (`websocket_inspection_budget_exceeded`, `websocket_inspection_limit`, `websocket_inspection_unavailable`, `websocket_message_hold_timeout` or `websocket_hold_limit_exceeded`). Observe records the same signals and keeps the socket open. Malformed frames already close in Block and are recorded in Observe.
- **No message content in logs.** Close reasons name the decision only; message bytes are never logged or stored.
