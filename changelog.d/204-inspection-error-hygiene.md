---
category: Changed
title: request-path inspection closes and compares errors explicitly
---

- **Inspection error hygiene, first slice.** The request-path inspection lifecycle now states what happens to every error: the Coraza transaction and buffered-body closes in managed, decode and streamed-response inspection are written as explicit best-effort cleanup (`defer func() { _ = tx.Close() }()`), each with the reason the discarded close error has no handler (results are already collected, the transaction is discarded, the response is already written). The XML tokenizer and XML body processor compare sentinel errors with `errors.Is` instead of `==`/`!=`, so a wrapped `io.EOF` is recognized. No behavior change: the closes already ran, in the same order, and `encoding/xml` returns `io.EOF` unwrapped — the fixes make the existing intent checkable and lint-clean, part of the #202 stage-4 lint burn-down that #204 slices by area. Remaining request-path slices (rate state, bot challenge, the ACME challenge write) follow in later PRs.
