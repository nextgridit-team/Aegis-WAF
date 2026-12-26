---
category: Fixed
title: Live traffic reads refuse unknown query parameters
---
- **Live traffic queries are validated strictly, like the access-log listing.** `GET /api/live-traffic` and `GET /api/live-traffic/applications/{id}` answer 400 naming an unknown query parameter instead of ignoring it, so a mistyped filter can no longer look as if it worked while the caller reads figures for more traffic than intended. The tail accepts `site_id` and `exclude_local`; the application detail accepts `source`. A repeated single-value parameter keeps its first value, as on the access-log listing. The dashboard sends no parameter that is now refused, and MCP reaches both routes through the same handlers, so agent calls are held to the same rule.
