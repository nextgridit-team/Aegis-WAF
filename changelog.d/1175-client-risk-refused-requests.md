---
category: Fixed
title: Client risk enforcement counts refused attacks again
---
- **Refused requests now score in enforce mode.** When request-time risk evaluation is skipped because an earlier stage refused the request, the deferred update still applies that request's managed-signature hits, scanner paths, rate denials, trap/robots signals and canary trips once per request. The original refusal is unchanged, and the raised score acts on later requests: repeated refused attacks reach the block tier, after which an ordinary request from that client receives 429 with `Retry-After`.
- **Same score in both modes.** Observe and enforce now accumulate the same contributions for the same traffic; canary trips also reach the enforce-mode record.
- **Standing blocks do not feed themselves.** Refusals by a country or address-list block or by the temporary-block overlay contribute nothing in either mode.
