---
category: Changed
title: Saving an application is split into named steps
---
- **Saving an application is split into named steps.** The application save path now runs one named step per stage (input validation and defaults, the stored optional fields an update inherits, recovery and access checks, certificate and hostname checks, the site and child rows, the create-only initial policy, the workspace invariants and the audit row) instead of one long function. Behavior, refusal messages, response fields and the API are unchanged.
