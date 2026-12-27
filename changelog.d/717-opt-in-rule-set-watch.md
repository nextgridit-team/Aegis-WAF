---
category: Added
title: Opt in to watch a newer rule set on live traffic before switching
---
- **Opt-in rule set watching.** Each policy can opt in, off by default, to watching a newer bundled OWASP CRS set beside its current set for a chosen window (default 60 minutes) before switching. The current set keeps protecting while the newer set only observes; the setting names the traffic floor and the result that allows the switch (`clean` or `exact`). If the newer set would newly block a request or let through one blocked today, the policy does not switch and reports the counts; too little traffic keeps watching and says so.
- **Never silent, one step back.** Policy reads and `GET /api/policies/{id}/rule-set-watch` report the setting, the run and its counters; `PUT /api/policies/{id}/rule-set-watch` changes it. Starting, continuing, keeping, switching and stopping are audited (`policy.rule_set_watch_*`), automatic switches use the normal policy save path and keep the one-step return, and going back turns automatic switches off until the setting is turned on again.
- **Measured cost beside the setting.** The setting states the measured cost: about 0.95 ms of inspection per watched request and about 25 MiB of engine memory per watched policy, per replica ([benchmarks](docs/benchmarks.md#rule-set-watch-shadow-cost-2026-12-27)).
