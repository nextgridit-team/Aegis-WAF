---
category: Fixed
title: Management TLS keeps the management certificate on connections without a server name
---
- **A management TLS connection without a server name prefers a certificate that covers the address.** With `MANAGEMENT_TLS=true`, an IP-address visit selects a stored certificate covering the listener's local address or a loopback name, the same way `auto` mode selects, instead of a longer-lived site certificate. When no stored certificate covers those names, `true` keeps the newest currently valid stored certificate so the listener, the built-in healthcheck and IP-address dashboard access keep working, while `auto` keeps the self-signed certificate. A server name that no stored certificate covers is still refused. Opening the dashboard by IP address reaches the sign-in page with the browser's certificate warning unless the served certificate covers that address.
