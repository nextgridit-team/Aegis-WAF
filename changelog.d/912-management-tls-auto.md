---
category: Changed
title: The self-signed management certificate survives restarts
---
- **The certificate of `MANAGEMENT_TLS=auto` is stored encrypted in PostgreSQL.** In v1.0.2 it stayed in process memory and changed with every restart. Now it survives restarts, is shared by replicas and is renewed before it expires. A matching stored certificate still takes over on the next connection without a restart.
- **Upgrade note.** Browsers show the certificate warning once more after the update, because a new certificate is created and then kept.
