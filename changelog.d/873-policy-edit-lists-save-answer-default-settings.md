---
category: Added
title: Batch policy edits, a policy save answer and default protection settings
---
- **Policy edits accept a short list under one revision and receipt.** `POST /api/policies/{id}/edits` accepts `{revision, edits}` with 1–20 edits applied together in one transaction (or the existing single `edit`); a refused edit names its position such as `edits[1].value` and stores nothing.
- **A policy save answers with its result.** `POST /api/policies` and `PUT /api/policies/{id}` return `{id, revision, applications, protection_status, rollback_revision}` instead of only `id`, with `rollback_revision` null on create.
- **`GET /api/protection-settings` includes applications that never saved settings,** marked `default: true` with the built-in defaults, and lists only applications in the caller's scope.
