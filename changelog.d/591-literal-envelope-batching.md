---
category: Security
title: Waived string literals are inspected in batches under the argument limit
---

- **Confirmed GraphQL string literals, upload file names, OData strings and decoded values are inspected in batches that each stay under the policy's argument limit.** A pass that would need more than sixteen batches records inspection `literal_limit` and rejects in Block; Observe records the marker and continues. The bound is listed in `docs/resource-limits.md`.
