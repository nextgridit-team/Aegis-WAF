---
category: Added
title: WebSocket connection control with origin, message-size, rate and socket limits
---
- **Per-policy WebSocket control.** Policies can allow or refuse WebSocket upgrades, restrict the `Origin` header to listed origins (or same-origin when the list is empty; requests without `Origin` pass), and cap message size, messages per second per socket and open sockets per client. Existing policies stay Off and keep today's forwarded behavior; new policies start in Observe. Block refuses a disallowed handshake with 403 (429 past the open-socket cap) and closes a violating socket with a standard WebSocket close code; Observe records the would-block signal and continues. Full WAF bypass skips these controls.
- **Close summary without content.** Each controlled socket writes one access row with its duration, client message and byte counts, outbound byte count and close reason; message content is never logged or stored.
- **Origin behavior documented.** Today's `Origin` header is forwarded unchanged to the upstream unless the application's header settings remove or replace it; the new allowlist adds gateway-side checking when the control is enabled.
