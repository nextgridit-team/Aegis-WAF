---
category: Fixed
title: Pre-application requests carry location and appear as No matching application
---
- **Pre-application rows gain location.** Requests answered before they match an application — unknown hostname `421`, SNI/Host mismatch `421`, ACME HTTP-01 challenges and `configuration_unavailable` — now carry country, first-level region and local-network reference like routed rows when location data is loaded, with the lookup in the background log worker. Without loaded configuration or a location database the row is still written with an empty location; older rows keep their stored empty location and are not backfilled.
- **No matching application in live traffic.** The live-traffic totals carry these requests once as the separate `site_id` 0 entry with `site_name: "No matching application"`, and the event tail labels the same rows with that name. Application-scoped callers do not receive the entry or its events. Blocking decisions, responses and client addresses are unchanged.
