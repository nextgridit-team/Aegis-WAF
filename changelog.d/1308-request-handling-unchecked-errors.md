---
category: Fixed
title: Request-handling errors are checked, logged or propagated instead of discarded
---
- **The request path no longer discards errors.** The 45 unchecked-error locations in the request-handling files now either return the error with context where a stored record could be lost, record the failure where the response or connection has already started, or keep the prior fallback value explicitly. Transaction rollbacks log unexpected failures, response writes and template renders log failures, type assertions check their result, and malformed stored origins or media types follow their existing safe fallback instead of being ignored.
- **Signature rule ids keep only valid ids.** A rule id that cannot be parsed as an integer is skipped instead of entering the signature id set with a clamped value, matching the category scan beside it. The buffer pool returns a fresh buffer if a foreign value reaches it instead of panicking.
- **Evidence.** The filtered strict-lint run (`golangci-lint run --tests=false --max-issues-per-linter 0 --max-same-issues 0 ./...` for errcheck, errchkjson, nilerr, errorlint, forcetypeassert and gosec G104) reports none of these findings in the listed files, down from 45 locations. Focused tests cover the signature id overflow and buffer pool fallback and fail without the fixes.
