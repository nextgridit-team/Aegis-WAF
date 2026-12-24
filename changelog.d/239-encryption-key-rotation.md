---
category: Added
title: Online encryption-key rotation
---

Sealed material — certificate private keys, ACME account keys, DNS-provider tokens, notification-channel and identity-provider secrets, bot-challenge answers, the shared rate-state password, AI-provider keys and administrator TOTP secrets — can now move to a new encryption key without downtime. `ENCRYPTION_KEY_PREVIOUS` configures a read-only ring of previous keys: the primary key stays the only sealing key, reads resolve each row's stored key identifier through the ring, and a background worker re-seals old rows onto the primary key in bounded per-row transactions with progress on `GET /api/key-rotation`. Rotation is reversible until the old key is removed, and removal is refused while any row still uses it: initialization fails naming the tables and counts, and the status route reports the stranded identifiers. Restarts and mid-rotation database restores resume from whatever is stored. [Rotation runbook](docs/deployment.md#encryption-key-rotation).
