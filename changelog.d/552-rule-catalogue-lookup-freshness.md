---
category: Changed
title: Rule catalogue lookup, feed freshness and new-rule notices
---
- **Filtered catalogue lookups.** `GET /api/rule-catalog` accepts `cve`, `technology`, `pack` and `updated_since` (RFC3339) filters plus `summary=true` (no spec or metadata) and bounded `limit`/`offset` pages. The unfiltered read keeps every field existing clients use.
- **Feed freshness.** `GET /api/rule-feeds` reports `catalogue_published_at` and `catalogue_revision` for the current catalogue rows, distinguishing the bundled seed from `last_success`, which only records completed network syncs.
- **Sync results and notices.** A successful sync reports the `rules_added` and `rules_updated` catalogue rule ids and records `feed.rule_added` / `feed.rule_updated` audit entries, so the change feed announces new rules without a full catalogue read.
- **Evidence.** A CVE lookup in summary form returned one matching catalogue entry and its technology, revision and provenance in under 4 KB; the synthetic-feed test observed added, revised and unchanged sync results and the matching change-feed entries.
