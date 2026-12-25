---
category: Security
title: Multipart bodies with many small parts are bounded before parsing
---
- **Multipart requests are capped at the policy's argument limit in parts.** Every part, field or file, is counted in a streaming pass before the engine parses the body. A body past the cap is rejected in Block with rule 200005 and the `argument limit N exceeded` reason, and in Observe it is forwarded unparsed with inspection `multipart_limit` and the same recorded denial. A 12,000-part, 960,945-byte body previously allocated tens of MiB per request and drove process RSS toward the 2 GiB container limit; the guard test keeps a sub-1 MiB, 12,000-part request under 32 MiB per request (measured about 3 MiB in Block and 6 MiB in Observe).
- **Measured bound documented.** The part limit and the pre-scan allocation ceiling are listed in `docs/resource-limits.md`, with the behavior in `docs/body-inspection.md`.
