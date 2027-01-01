---
category: Added
title: Simulation reports distinct affected clients per application
---
- **`simulate_rule_impact` reports distinct clients per application.** Each `applications` entry now carries `sampled_clients`, `newly_blocked_clients` and `newly_unblocked_clients` beside the request counts: the distinct client addresses recorded on that application's sampled requests, and how many of them the candidate newly blocks or newly unblocks. A client counts once however many requests it sent, so a blast radius reads as clients and requests together.
