# Protocol coverage investigation: WebSocket frames, binary gRPC and HTTP/3

> **Investigation record.** This is a dated investigation, not an implementation or current coverage claim. See [Body inspection](body-inspection.md) and [Current limitations](limitations.md).

Issue #241. This is an investigation, not an implementation: for each protocol it covers the
attacks carried in practice, what inspecting it would need in this architecture, the measured or
estimated cost, the failure modes, and a recommendation with its follow-up issue's scope. The
prototype benchmarks behind the measured numbers live in
`internal/app/protocol_coverage_benchmark_test.go` and run with
`go test -run '^$' -bench 'BenchmarkWebSocket|BenchmarkGRPC' ./internal/app`.

The measured costs below come from the real managed-inspection engine (the same
`inspectManaged` path every request takes) on the review rig (Ryzen 9 7950X3D, `-benchtime
5000x`, two runs). The reference point is the shipped `BenchmarkDecodeInspection` on the same
machine: **1.1–2.4 ms and ~230–360 KB per engine transaction** for ordinary body shapes. That
transaction cost is the backdrop for everything below: protocol parsing is cheap; the engine
transaction is not, and the question for every protocol is how often a connection forces one.

## 1. WebSocket frame inspection

### What attacks it carries

After the HTTP Upgrade handshake, a WebSocket relay carries arbitrary payloads with no request
semantics: SQL injection and XSS text in chat/collaboration frames, command injection into a
backend that logs or executes frame content, exfiltration over the reverse direction, and
CVE-style exploit strings against the application behind the socket. Today a client that sees a
blocking request response can open a socket and send the same payload as a text frame — the
frames are forwarded uninspected (the body inspection releases its reservation at the handshake;
`internal/app/managed_inspection_reader.go`'s `bufferedSignatureBody` comment states the invariant:
"WebSocket lifetime and response streaming never hold an inspection slot").

### What inspection would need

- **Frame parsing (RFC 6455)**: opcode, mask (client-to-server frames are always masked), the
  7/16/64-bit length forms, control frames interleaved with data. Measured in the prototype:
  **223–303 ns and 192 B per frame** — negligible.
- **Message reassembly**: fragmentation (`FIN=0` continuation frames), the per-message size
  bound (the existing body-limit knobs apply naturally), and the compression extension
  (`permessage-deflate`) — a decompression bomb is the WebSocket analogue of the existing
  response-body bomb and needs the same bounded-decompression treatment.
- **Per-direction policy**: client-to-server frames are the inspection target; server-to-client
  frames would ride the existing response-inspection machinery. A single policy knob
  (off/inspect-inbound/inspect-both) covers the practical cases.
- **What CRS can meaningfully match**: text frames fed as a synthetic argument (or a JSON
  document, when the application's subprotocol is JSON) run through the full detector set —
  SQLi, XSS, RCE families all apply unchanged. Binary frames carry no text to match; only
  size and rate controls apply.

### The measured cost

The prototype runs a text frame's payload through the real engine as a JSON body:
**1.1–1.8 ms and ~210 KB per frame** — the full engine-transaction cost, matching
`BenchmarkDecodeInspection` on the same machine. The consequence: at even 50 messages/second
per socket, per-frame full inspection costs a core per ~11 active sockets. **A per-frame engine
transaction is not viable**; the design must bound how often it runs.

### Failure modes

- **Slow inspector vs. live relay**: the frames are being relayed while inspection runs. The
  existing response-streaming pattern (bounded windows, drop-not-block on saturation) is the
  model: inspection must never apply backpressure to the relay.
- **Fail-closed**: an inspection that errors (not merely finds a match) on a frame in block
  mode must close the connection, not pass the frame — the connection is one client's
  authenticated context, unlike a request. The observe mode logs only.
- **Reassembly exhaustion**: unbounded continuation or compressed messages need explicit caps
  before assembly, in both directions.

### Recommendation: build, as a bounded, sampled inbound inspector

The follow-up issue's scope: an inbound frame inspector with (a) RFC 6455 parsing and
per-message bounds including `permessage-deflate` decompression caps, (b) text messages fed to
the existing detectors as synthetic arguments, (c) a per-connection sampling budget (N
inspected messages per second, the response-streaming window pattern) with a documented
blind-spot disclosure, (d) block mode closing the connection on a match, observe mode logging,
and (e) binary frames covered by size/rate only, stated. The unsampled, per-frame variant is
explicitly out of scope: the measurement above prices it out.

## 2. Binary gRPC

### What attacks it carries

gRPC carries protobuf-encoded method calls over HTTP/2. The attacks are the same payloads
(SQLi, XSS in reflected fields, command injection into streaming methods) wrapped in binary
framing — invisible to every text-based detector today. The `application/grpc` content type
already bypasses body inspection as unsupported.

### What inspection would need

Two tiers, with very different costs:

- **Schema-less (always available)**: the gRPC length-prefix framing (the 5-byte header) and the
  protobuf wire format are self-describing enough to extract every length-delimited field
  without a schema. The prototype walks the wire format, recursing into nested messages with a
  depth bound, and keeps fields that are plausibly text: **132–257 ns and 72 B per message** —
  free. Feeding the extracted strings through the engine as text costs the usual transaction
  (**1.4–2.0 ms per message** in the prototype, in line with the reference benchmark).
- **Schema-based (per application)**: protobuf descriptors uploaded per application — the same
  shape as the API-contract import (#237/#288: an OpenAPI document per application, versioned,
  audited, replacing wholesale). With descriptors, fields resolve to names and types, the
  arguments can be fed to the detectors with real names (matching the existing
   argument-name-keyed exclusions and waivers), and unknown fields become visible as
  anomalies. Reflection (asking the server for its schema at runtime) is strictly worse:
  it doubles the trust surface (the inspected server describes itself) and adds a runtime
  dependency on the upstream's goodwill.

### The measured cost

Extraction is negligible; the engine transaction per message is the whole cost, and gRPC
messages arrive in streams — a bidirectional stream can carry hundreds per second, so the same
sampling-budget question as WebSocket applies. The schema tier adds the descriptor upload,
versioning and audit surface — real but bounded, and it rides machinery the API-contract work
already built.

### Failure modes

- **Malformed framing**: the 5-byte prefix and the wire walk must be bounds-checked (the
  prototype's walker stops at the first malformed field); a malformed message in block mode
  refuses the request (the existing unparseable-body treatment), in observe mode logs.
- **Schema drift**: an application's descriptors aging out of sync with the server produces
  false unknown-field noise, not misses — fail toward refusing the descriptor set with a clear
  error rather than silently mismatching.
- **The compression flag** (the gRPC header's compressed bit) needs the same bounded
  decompression as WebSocket's deflate.

### Recommendation: build the schema-less tier, link the schema tier to the API-contract path

The follow-up issue's scope: (a) the gRPC framing and wire-format walker with bounds and the
compressed-bit handling, (b) extracted text fields fed to the existing detectors as synthetic
text arguments under a per-stream sampling budget, (c) the descriptor-upload tier as an
extension of the API-contract import (a `grpc-descriptor` document kind alongside OpenAPI),
reusing its versioning, audit and scoping. Reflection is rejected: document it as out of scope.

## 3. HTTP/3 (QUIC)

### What attacks it carries

HTTP/3 changes the transport, not the application semantics: the request grammar, headers and
bodies are the same HTTP the gateway already inspects. The security questions are transport
ones — QUIC handshake amplification, connection-ID migration games, 0-RTT replay of requests —
plus the operational fact that a UDP listener is a new flood surface.

### What inspection would need — and why it is almost free

Terminating HTTP/3 at the gateway with `quic-go`'s `http3` package produces ordinary
`*http.Request`s served by the same `http.Handler` `Public` already is. **Every existing
control applies unchanged**: the managed inspection, the policies, the bot layer, the rate
state, the access log — nothing downstream of the listener knows the transport. The cost is
the termination itself, and it is where all the risk concentrates:

- **Library maturity**: `quic-go` is the de-facto Go implementation (Caddy, and the ecosystem
  broadly, terminate production QUIC on it); the `http3` server API is stable. The supply-chain
  cost is one module, an unusual property for this repo's zero-runtime-dependency dashboard
  discipline — but it is server-side, behind no public contract, and replaceable behind the
  listener seam.
- **UDP load characteristics**: QUIC multiplexes every connection over one UDP socket.
  The existing flood controls are per-TCP-connection (connection limits, per-IP budgets); they
  need their per-QUIC-connection equivalents measured against the handshake cost, and the raw
  UDP packet rate needs a kernel-level or listener-level cap before anything user-visible
  floods. This is the real work of the stage, and it is DoS engineering, not inspection.
- **0-RTT**: early data replays a request the client sent before. The safe posture is to
  refuse 0-RTT at the gateway (reject early data) — the requests then pay a full round trip,
  and no replay window exists.

### Failure modes

- QUIC version/transport negotiation failures are connection-level, invisible to HTTP —
  they log as listener errors, never as WAF blocks.
- A certificate that serves HTTP/1.1-2 but not QUIC's TLS 1.3-only handshake needs a startup
  check with a clear configuration error, not a runtime surprise.
- The UDP flood surface failing open (listener overwhelmed) is an availability failure, not an
  inspection bypass — but it must be bounded by an explicit packet-rate cap.

### Recommendation: build, terminate at the gateway, opt-in Alt-Svc, refuse 0-RTT

The follow-up issue's scope: (a) an `http3` listener on the HTTPS port's UDP sibling serving
the same handler, (b) Alt-Svc advertisement **opt-in per site** (default off: advertising HTTP/3
moves clients onto the new surface, which is a rollout decision, not a default), (c) 0-RTT
refused, (d) the per-connection flood-control equivalents and a documented raw-UDP rate bound,
(e) the TLS 1.3-only certificate check at configuration time. The inspection itself needs no
follow-up: it is the same handler.

## Summary

| Protocol | Parse/extract cost (measured) | Engine cost per unit | Recommendation |
|---|---|---|---|
| WebSocket frames | 223–303 ns / frame | ~1.1–1.8 ms / message | Build: bounded, sampled inbound frame inspector with per-message caps and deflate bounds |
| Binary gRPC | 132–257 ns / message | ~1.4–2.0 ms / message | Build: schema-less extraction tier now; descriptor tier via the API-contract path; reflection out of scope |
| HTTP/3 | n/a (library termination) | zero beyond termination | Build: same-handler termination, opt-in Alt-Svc, 0-RTT refused, UDP DoS engineering |

The common thread the measurements establish: **the protocol layers are free; the engine
transaction is the budget**. Any per-frame or per-message design that pays it unsampled is
priced out by a factor of ~10⁴ against the parse cost, so the sampling and bounding discipline
the response-streaming path already uses is the load-bearing part of each recommendation.
