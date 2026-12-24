---
category: Security
title: Trusted-proxy identity audit, PROXY protocol support and verified-identity coverage
---

- **PROXY protocol support for TCP load balancers.** Setting `PROXY_PROTOCOL=true` makes the public HTTP and HTTPS listeners require a PROXY protocol v1 or v2 header on every connection and read it before TLS and HTTP; a missing, malformed or oversized header closes the connection before any request is parsed. The claimed client address is honoured only when the connection peer is in the application's trusted-proxy list, exactly like a forwarded header, and the management listener is never wrapped. The flag defaults to off.
- **Application sign-in access rows use the verified client address.** Requests that stop at the application access gate now record the trusted-proxy-resolved address on their access rows instead of the transport peer, matching the identity the sign-in throttle already used.
- **Trusted-proxy identity coverage.** Tests pin the default of no trust, spoofed headers from untrusted peers, multi-hop chains, malformed and oversized values, IPv6 and IPv4-mapped addresses, mixed `X-Forwarded-For` and `Forwarded`, proxies that append instead of replace, and the verified address as used by upstream forwarding, rules, rate limits, bot scoring, client risk, geolocation, connection limits, captured evidence and access rows; deployment guidance adds Cloudflare, AWS load balancer and nginx examples.
- **Upgrade note.** None required: `PROXY_PROTOCOL` defaults to off and existing header settings behave as before. Enable it only on replicas behind a TCP load balancer that sends the header, because headerless connections are refused while it is on.
