---
category: Added
title: Security event schema documents every field request events can carry
---
- **Complete request event schema.** `docs/security-events.schema.json` now declares every field a request event can carry, including the conditional diagnostic layers (`decoded`, `graphql`, `headers`, `path`, `xml`, `client_fingerprint`, `websocket`, `request_sample`), the always-present replica, sequence, request time, method, policy and bot/network fields, the evidence identifier, and the log handler envelope (`time`, `level`, `msg`), with nested shapes and basic types. `additionalProperties` stays `true` and the contract stays version 1.
- **Emitter parity test.** A test emits real request events with every optional part switched on and compares the emitted keys and basic types with the declared schema properties in both directions, so a new emitted field or a stale schema property fails the suite without adding a schema-validator dependency.
