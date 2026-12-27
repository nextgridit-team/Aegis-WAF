---
category: Added
title: Applications carry optional technology labels
---

- **Per-application technology labels.** `POST /api/sites` and `PUT /api/sites/{id}` accept optional `technologies` labels: 1–64 bytes each, at most 16, no duplicates. `GET /api/sites` and MCP `list_applications` return them, as an empty list for an unlabelled application. `GET /api/sites?technology=<label>` and `list_applications` with `technology` select labelled applications without reading policy specs, and `protection_totals` counts only the returned applications. A site update that omits the field keeps stored labels; an explicit empty list clears them. [Applications](docs/applications.md), [management API](docs/management-api/00-overview.md).
- **Technology-scoped guards follow the application.** A technology-scoped catalogue guard checks the application's own labels first; the assigned policy's `community_mitigations.technologies` remains the fallback for an application without labels, so a shared policy can protect PHP and Node.js applications without each stack's guard matching the other and existing enforcement is unchanged. Configuration bundles carry the labels. [Rule feeds](docs/rule-feeds.md).
- **Upgrade note.** Schema 59 adds `sites.technologies` with an empty-list default; existing applications read as unlabelled and keep their current policy-level enforcement. Update every replica before relying on the new field or filter.
