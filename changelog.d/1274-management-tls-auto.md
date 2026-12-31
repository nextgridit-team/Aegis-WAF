---
category: Added
title: Management HTTPS from the first start with MANAGEMENT_TLS=auto
---
- **`MANAGEMENT_TLS=auto` serves the management listener over HTTPS immediately.** A stored certificate covering the requested hostname is used when one exists; otherwise a self-signed certificate generated at start answers the browser, including access by IP address where no server name is sent.
- **The self-signed certificate stays in process memory and is renewed before it expires.** It is not stored in PostgreSQL, so no database change or migration is needed; a restart or another replica generates its own self-signed certificate until a stored certificate covers the management hostname.
- **Plain HTTP on the management port redirects to HTTPS.** The redirect keeps the same host and port and never serves the sign-in page or accepts a password. The built-in healthcheck follows the mode, the Secure cookie rule is unchanged, and the plaintext warning does not show in this mode.
- **Upgrade note.** `MANAGEMENT_TLS=true` and `false` keep their previous behavior. The deployment guide explains the browser warning, how to check the certificate fingerprint and how to replace the certificate.
