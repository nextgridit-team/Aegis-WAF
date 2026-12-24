## Metrics

`GET /metrics` on the management listener returns authenticated Prometheus exposition using a dashboard session or source-restricted Read key over HTTPS (MCP enablement is independent). `GET /api/metrics` is a session/MCP-readable alias. Scrape every replica; counters are replica-local and reset on restart. See [observability, labels and histogram semantics](../observability.md).

