---
category: Added
title: Serve the management dashboard over HTTPS from the first start with MANAGEMENT_TLS=auto
---

- **`MANAGEMENT_TLS=auto` serves the management listener over HTTPS before any certificate is stored.** When no stored certificate matches the connection, Aegis uses a self-signed certificate whose private key is sealed in PostgreSQL with the deployment encryption key, the same certificate on every replica, reused across restarts and renewed automatically inside the last 30 days of its 365-day life. A matching stored certificate takes over on the next configuration refresh without a restart, for connections that send its name. `MANAGEMENT_TLS=true` and `false` behave as before.
- **Plain HTTP on the management port redirects to HTTPS** on the same host and port (or answers with a short plain-text refusal) and never serves the sign-in page or accepts a password. The container health check follows the auto mode, the Secure session cookie rule is unchanged, and the plaintext-listener warning and alert do not fire in this mode.
- **The guide covers the browser warning**: [remote HTTPS management](deployment.md#remote-https-management) explains the one-time warning, how to compare the SHA-256 fingerprint with the logged value and `openssl` output, and how to replace the self-signed certificate with a trusted one.
