---
category: Fixed
title: Strict query-parameter routes reject query strings they cannot fully represent
---
- **Every parameter now reaches the strict validation.** The management API routes that validate query parameters through an allowlist — the access-log listing and export, the audit listing, the client-risk listing, the live-traffic tail and summary, and saved-search apply — read the query through one shared reader that refuses a query string the standard parser cannot fully represent, answering `400` with the offending pair named. Previously such a query was served as if the unrepresentable pair had not been sent, so the filters of that pair were left out of both the view and the refusal the allowlist exists to give. Valid queries, including percent-encoded delimiters such as `%3B` inside values, behave exactly as before.
