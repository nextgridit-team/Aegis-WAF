---
category: Fixed
title: Request context is passed through handlers and callbacks where it was missing
---
- **Callbacks and helpers now use the caller's context.** Transaction callbacks in the management API take the request context instead of creating their own, the request flow and websocket inspector pass the request through their helpers, and the readiness probe and listener in the command use request-scoped calls with a time limit instead of context-free ones.
- **Work that must outlive a request keeps a bounded context of its own.** Issuance clean-up and lock release, forwarding-refusal audit writes, and the access-log database writer keep the request's values without its cancellation and state in a comment why, with their existing time limits. The stdout and export event emitter logs with its own context and carries a narrow documented exception at its two callers.
- **Evidence.** The filtered strict-lint command from the issue (`golangci-lint run --tests=false --enable-only contextcheck,noctx --max-issues-per-linter 0 --max-same-issues 0 ./...`) reports 0 issues. Focused tests pin that a cancelled request context ends a handler's transaction before a query runs and that a forwarding-refusal audit record is still written when the triggering context is already cancelled.
