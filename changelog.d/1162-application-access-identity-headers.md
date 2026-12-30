---
category: Added
title: Applications can receive the signed-in user's identity in trusted proxy headers
---
- **Optional identity header forwarding.** Per-application `identity_headers` settings can send the signed-in subject, user name, email and groups to the upstream application, using the fixed `X-Aegis-Identity-*` names or one custom header name per field. Forwarding is off by default, requires sign-in, and is configured in Application access or `PUT /api/application-access/{id}`.
- **Spoofing protection.** Every incoming `X-Aegis-Identity-*` and configured header is stripped before inspection and forwarding in all spellings, repeated headers, underscore variants, trailers and on signed-out requests; only an allowed signed-in visitor's upstream request and WebSocket opening request receive Aegis's own values.
- **Cleaned, bounded values.** Values are percent-encoded to ASCII, groups are comma-separated with embedded commas escaped, at most 100 groups and 8 KiB per value are forwarded, and an over-limit identity refuses the request with 403 instead of sending a shortened group list. Values are personal data and never appear in access logs, samples or the configuration export.
- **Guidance and docs.** The dashboard states in one sentence that the application must be reachable only through Aegis, and the guide includes Grafana and Jenkins example settings. The signed-token header option is split into a separate issue.
- **Evidence.** New Go tests cover validation, encoding, limits, stripping of every spelling and trailers, signed-in and signed-out delivery, WebSocket opening requests, and configuration export exclusion; widget validation and the browser suite cover the new access form controls.
