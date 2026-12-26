---
category: Fixed
title: Unparseable query strings are rejected instead of dropped
---
- **Query strings Aegis cannot parse are refused before forwarding.** A request whose query carries a semicolon separator, an invalid percent escape, or more than 10,000 parameters passed inspection and was then forwarded by the Go reverse proxy with the offending segments silently removed — the whole query when every segment was affected — and surviving parameters re-encoded and reordered. Aegis now answers it with `400 Bad Request` (`unparseable_query`) and records the `unparseable_query` signal on a blocked access row, so the client sees the failure instead of the upstream receiving a changed query. Valid queries, including percent-encoded delimiters such as `%3B`, are forwarded verbatim.
