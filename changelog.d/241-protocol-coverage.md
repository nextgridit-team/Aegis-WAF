---
category: Added
title: protocol coverage investigation
---

- **WebSocket frames, binary gRPC and HTTP/3 are priced.** A design document (docs/protocol-coverage.md) covers, per protocol, the attacks carried, what inspection needs in this architecture, measured or estimated costs, failure modes and a recommendation with its follow-up scope: a bounded, sampled inbound WebSocket frame inspector (the prototype measures frame parsing at ~0.3 µs and a full engine transaction at ~1.1–1.8 ms per message, so unsampled per-frame inspection is priced out); a schema-less gRPC string-extraction tier now with the descriptor tier linked to the API-contract import path and reflection rejected; and HTTP/3 terminated at the gateway on the same handler with opt-in Alt-Svc, refused 0-RTT and the UDP DoS engineering as the real work. Prototype benchmarks (internal/app/protocol_coverage_benchmark_test.go) run against the real managed-inspection engine; docs/limitations.md links the investigation.
