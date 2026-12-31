---
category: Changed
title: Rule impact simulation is split into named steps
---
- **Rule impact simulation is split into named steps.** The rule-impact simulation path now runs one named step per stage (input limits and candidate digest, route and scope resolution, the candidate transaction, sampled access metadata, synthetic test payloads, the receipt dependency and eligibility, and receipt issuing) instead of one long function. Behavior, refusal messages, the simulation summary and the receipt format are unchanged.
