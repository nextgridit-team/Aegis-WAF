## AI provider configuration

Compatibility routes for the legacy revisioned OpenAI-compatible provider endpoint.
They store an endpoint and model and discover model metadata; they do not enable inference, send traffic for analysis or authorize automatic policy changes.
Session/CSRF or the matching MCP configuration scope applies.

- `GET /api/ai/provider`: returns `{configured, base_url, has_api_key, model, models, checked_at, revision}`; the stored API key is never returned, and `has_api_key` reports whether one exists.
  An unconfigured installation returns `configured:false`, an empty model list and revision `0`.
- `PUT /api/ai/provider`: `{base_url, api_key, clear_api_key, model, revision}`.
  `base_url` is an HTTP(S) API base URL without credentials, query parameters or fragments; its path defaults to `/v1`, request-endpoint suffixes are rejected, public endpoints require HTTPS, private/loopback endpoints may use HTTP, and link-local or metadata addresses are rejected.
  `api_key` is at most 4096 printable ASCII characters; send either `api_key` or `clear_api_key`, never both.
  Changing `base_url` without a new key requires `clear_api_key`.
  `revision` must equal the current revision or the request returns 409.
  Returns the saved view and audits `ai.provider.saved`.
- `POST /api/ai/provider/test`: same input shape as `PUT`; resolves the submitted or stored credentials and calls the endpoint's `/models` route with optional Bearer authentication (bounded size and time, verified TLS, no redirects or environment proxies).
  Returns `{models, base_url, inference_tested:false}`; discovery failures return 502 and audit `ai.provider.test_failed`.
- `DELETE /api/ai/provider`: `{revision}`; deletes only when the revision matches, otherwise returns 409 when the provider changed or was already removed.
  Returns `{removed:true}` and audits `ai.provider.removed`.
