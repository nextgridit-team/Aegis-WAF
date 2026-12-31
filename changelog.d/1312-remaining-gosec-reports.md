---
category: Changed
title: Remaining security-checker reports carry reviewed exceptions
---
- **Remaining security-checker reports are documented.** The 23 non-G104 `gosec` findings on 21 source lines now each carry a narrow `//nolint:gosec` exception with its reason, covering operator-configured paths, validated redirect origins, local readiness probing, RFC 6238 TOTP, bounded integer conversions, the bounded XML inspection decoder and the fixed-size rate-limit index. No runtime behaviour changes.
- **Evidence.** At the commit carrying this change, `golangci-lint run --tests=false --enable-only gosec ./...` reports only G104 findings, which other stages of #202 handle, down from 23 non-G104 findings.
