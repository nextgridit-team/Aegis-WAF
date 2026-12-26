---
category: Added
title: Show requests refused by the framing check in the access log
---
- **Framing refusals are recorded.** Each request the request framing guard refuses now writes one pre-application access row with its time, public listener (`http` or `https`), resolved client address from a trusted PROXY protocol claim when the host names a configured application, status `400` and the fixed signal `ambiguous_request_framing`. The row counts as blocked in the dashboard and metrics.
- **Host attribution and privacy.** The host stored is a single checked and shortened Host header value; the row names an application only when that host is certain (single complete Host line matching a configured application, and agreeing with TLS SNI on HTTPS). Every other row is unassigned (site id 0), visible only to administrators with access to all applications. No raw request bytes, header values or bodies are stored.
- **Bounded under flood.** Refused rows use the existing access queue, retention and loss counters; a flood drops rows non-blockingly and the drops are counted. The new `access_logs.listener` column arrives through an additive migration that defaults to empty for existing rows.
