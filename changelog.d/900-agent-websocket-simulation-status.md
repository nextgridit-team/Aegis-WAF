---
category: Added
title: WebSocket message simulation and status for agents
---
- **Simulate a WebSocket message before a change.** `simulate_rule_impact` test payloads accept `websocket_message` (one client-to-server text message, GET handshake, no `body` or `response`, optional `scheme` `http` or `https`, at most 64 KiB). The simulation runs the candidate policy's WebSocket control (handshake allow and origin, message-size limit) and the same cheap first check, managed-signature pass, custom-rule pass, scoped exceptions and Observe/Block decision as the message check, reporting them with `websocket` and `websocket_message` explanation layers; the handshake's other request layers are not re-evaluated, so test those with a plain request payload.
- **Protection status says whether messages are checked.** `protection_status` on `GET /api/sites` and `list_applications` adds `websocket:{mode,messages_checked}` at the top level and per client scope (`mode` is `off`, `observe`, `block`, or `mixed` when scopes differ); `off` does not inspect messages, while `observe` and `block` do.
- **Documented and bundled.** The agent skill, management API reference and agent access guide describe the WebSocket modes, message inspection, scoped exceptions by handshake path and `json.<field>`, and the `websocket_message` simulation payload.
