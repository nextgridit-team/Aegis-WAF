---
category: Fixed
title: Unparseable urlencoded form bodies are refused before forwarding
---
- **Forms Go cannot parse are refused.** A urlencoded form body holding a raw `;` separator or a percent sign not followed by two hex digits is one Go's `url.ParseQuery` rejects, while a WHATWG/Node parser keeps the text as a literal value. Managed signature inspection now answers such a body with `400 Bad Request` before forwarding in Block, recording `inspection: unparseable_form`, rule `200002` and the `request_body_parse_error` signal with a short reason; Observe records the denial and forwards the body unchanged after still scoring its arguments. Escaped `%3B` and `%25` are accepted, and the check covers the inspected prefix under the policy's body limit. The two parser-differential harness cases now expect rejection. [Request framing](docs/request-framing.md).
