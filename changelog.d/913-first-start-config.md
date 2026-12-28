---
category: Added
title: First start without a script creates the key and setup code in /config
---
- **First start in `/config`.** When `/config` is mounted and writable, Aegis creates a missing `encryption_key` and `bootstrap_secret` there on first start with mode 0600, readable only by its own user, and the container keeps running as any non-root user ID with a read-only root filesystem. Environment values always win over these files. A database that already holds encrypted data is never given a new key: a missing or wrong key stops startup with a clear message. Tests cover first start, restart, a lost or wrong key with existing data and two replicas starting together.
- **Separate database settings.** `DATABASE_HOST`, `DATABASE_PORT` (default `5432`), `DATABASE_NAME`, `DATABASE_USER` and `DATABASE_PASSWORD` or `DATABASE_PASSWORD_FILE` work instead of `DATABASE_URL`. Any character in the password is preserved, mixing the two forms is refused, and an empty setting counts as not set. A wrong password, a missing database and an unreachable server each give a plain-language message without the password.
- **Documented backup pairing.** The deployment guide explains that `/config` and the database must be backed up and restored together and why the encryption key in `/config` cannot be recreated over existing encrypted data.
