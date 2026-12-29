---
category: Fixed
title: A signed rule description keeps the release identity of its unsigned image copy
---
- **Signing a rule description no longer conflicts with the bundled copy.** The manifest revision check hashes the descriptor without its `signature` field, while the signature is verified separately against the downloaded package. Existing installations keep their stored digest, so a signed release at the same revision syncs over the seeded catalogue and leaves the configuration version unchanged.
- **Changed contents and rollbacks stay refused.** A lower revision, or a different package or name under the same revision, is still rejected and leaves the last-good catalogue intact.
- **Release checks follow the same identity.** Signing an already built descriptor at its existing revision passes the community rule revision check, while any change to the release contents still requires a higher revision.
- **Updates from v1.0.0.** v1.0.0 stored the signed description with its signature. The same description is still accepted after the update.
