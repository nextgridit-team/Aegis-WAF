## Shared counter settings

Shared counter configuration: `GET/PUT /rate-state`, `POST /rate-state/test`. Fields are `backend` (memory/redis), `address` (host:port), optional `username`/write-only `password`, `clear_password`, `tls`, `timeout_ms` (20–250, default 100), and current `revision`. Reads return nested `settings`, `has_password`, loaded revision and failure count. Configuration scope covers MCP; PUT requires simulation. See [optional Redis/Dragonfly counters](shared-rate-state.md).

