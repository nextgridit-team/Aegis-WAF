---
category: Fixed
title: Early access rows behind a trusted proxy record the client address
---
- **Early rows resolve the visitor.** Access rows written before a request matched a protection policy — an ACME HTTP-01 challenge response and a TLS SNI/Host mismatch — now resolve the client address through the trusted-proxy policy of the application their Host names, using the same rules as a routed request, including a trusted PROXY protocol claim. Behind a trusted proxy these rows record the visitor instead of the proxy's address.
- **Peer-addressed rows stay explicit.** An unknown hostname, a response while configuration is unavailable and a framing refusal whose Host names no configured application keep the transport peer; with no trusted-proxy entry no forwarding header is read, so a spoofed header never changes an early row or any enforcement decision.
