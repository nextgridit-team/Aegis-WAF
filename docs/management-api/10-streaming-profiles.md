## Application streaming profiles

Site writes also accept `traffic_profile` (`web`, default, `api`, or `streaming`) and `stream_window_bytes` (4096–65536, default 8192).
API and streaming profiles return JSON gateway denials, omit browser-header mismatch scoring and do not issue/accept browser CAPTCHA clearance.
Suspicion above the policy threshold blocks in Block mode; Observe records it.
Website retains selective CAPTCHA.
Streaming flushes immediately and uses bounded response windows when policy response inspection is enabled.
A match can terminate remaining output, not retract previously sent bytes.
See [streaming behavior and telemetry](../body-inspection.md#sse-and-streaming-api-profiles).

Site writes also accept optional visitor block page lines: `block_title` (at most 80 bytes), `block_contact` (at most 200 bytes) and `block_reference` (at most 80 bytes), each plain text without control characters — anything else is rejected with 400.
Empty values select the built-in page.
Website-profile denials and gateway errors render the HTML block page; API/streaming profiles and requests whose client sends `Accept: application/json` keep the JSON error shape.
Every public response carries `X-Request-ID` matching the access row's `request_id`, and an upstream-supplied `X-Request-ID` is stripped so the correlation value always identifies the WAF request.
See [visitor block responses](../body-inspection.md#visitor-block-responses).

