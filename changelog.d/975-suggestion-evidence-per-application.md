---
category: Security
title: The suggestion evaluator keeps each application's address evidence per application
---
- **Per-application suggestion evidence.** The suggestion evaluator now keeps each application's busiest at-threshold source addresses per application, so one application's address evidence is complete regardless of how busy the gateway's other applications are. Every application's spray check and address list are computed from its own window evidence.
