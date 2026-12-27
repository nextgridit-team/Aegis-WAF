---
category: Added
title: Record matched CRS target names in access logs and request details
---
- **Matched target names per rule.** Access-log `managed_signatures.targets`, `get_request_details` and `list_access_logs` now name the request collection and key each matched detection rule hit (for example `{"942100":["ARGS:q"]}`), never the matched values. At most sixteen names are recorded per request and each is capped at 160 bytes; scoring rules such as 949110 are omitted.
- **Untrusted display text.** Responses mark the names with `targets_untrusted: true`; they are visitor-supplied text and belong in escaped display output.
- **Evidence.** Engine tests send a request with a benign and an attacking parameter and assert that only the attacking parameter is named, plus the per-request and per-name bounds.
