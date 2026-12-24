---
category: Added
title: Risk-scoring stage 5: measured efficacy
---

- **Client-risk efficacy scenarios.** `tests/efficacy_risk.py` scripts the two part-10 scenarios from the client-risk-scoring design against the isolated stack, with a feature-off control: the multi-request scanner (tier assignment reaches the challenge tier within a bounded probe count, the block tier under sustained probing, and the record decays below the log tier within two half-lives of stopping) and the shared-IP benign population (the legit corpus plus the held-out benign sets from one source IP with fingerprinting off, and over HTTPS with per-client TLS fingerprints and the bad actor interleaved — per-case zero false-positive rise, tier reach per identity, and the NAT separation). Tier actions are stage 3; the scenarios measure tier assignment, and the numbers are posted to the Scorecard (#108). The corpus/held-out/replay request plumbing moved to `tests/efficacy_lib.py`, shared with the single-request harness (no behavior change).
