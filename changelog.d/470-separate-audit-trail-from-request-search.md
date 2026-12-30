---
category: Changed
title: Audit & requests separates the audit trail from the request search
---
- **Two addressed views.** Audit & requests opens on **Requests** at `#activity`, holding the request filters, the request list, saved searches and the bounded export. **Audit trail** lives at `#activity/audit` with the administrative filters and the audit table. Each view loads its own data and keeps its own filters in the URL, so a reload or shared link returns to the same view and the back button moves between them.
- **Filters in one row, the rest on demand.** Application, decision and the time window stay visible in one row; the remaining request filters open behind **More filters**. Every active filter shows as a chip whose removal drops that filter and keeps the others.
- **Existing links keep working.** Links into `#activity?…` still open the request search, saved searches still store the request filters, and the audit table still links a policy change to its policy history.
- **Evidence.** The investigation and page-header browser suites cover the two tab addresses, the one-row common filters with the rest on demand, removable filter chips, the filtered export link and saved searches; the accessibility and text suites walk both views.
