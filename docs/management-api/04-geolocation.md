## Geolocation and location dashboards

- `POST /geolocation/local/detect`: explicitly discover this serving replica’s outbound public IP through a fixed HTTPS ipify endpoint (five-second timeout, bounded response, redirects rejected).
  Returns `{public_ip,provider:"ipify",source:"replica_egress"}` without saving settings; authenticated session and CSRF required, MCP configuration scope.
  Returns 503 on detection failure; manual entry remains available.
- `GET/PUT /geolocation/local`: shared display-location reference `{public_ip:"<public IPv4/IPv6>"}`; empty clears it.
  GET also returns cached `country` and optional `region`.
  Matching local IP objects assign this approximate location to future logs only; real client IPs and Geo enforcement are unchanged.
  Request records expose `observed_country`, `location_source` (`local_reference`, `local_unlocated`, or empty for observed/legacy), and `location_reference_ip`.
- `POST /geolocation/sync`: `{detail:"country"|"city",auto_sync:true|false,accept_license:true}` returns 202 queued; `GET /geolocation/status` returns data timestamps, job/error/sync status.
  Existing `POST /geolocation/update` is the synchronous Country-only compatibility endpoint.
- `GET /dashboard/regions?country=US&minutes=15&site_id=1&region=WA`: counts plus up to 20 recent requests.
  Site/region optional; minutes 5/15/60; `region=unknown` selects missing regions.
  Logs include `region_code`, `region_name`, `network_access`; a network decision recorded on an unreliable client identity (a missing, malformed or oversized forwarding chain) carries `identity_unreliable: true` inside `network_access`.
- `GET /dashboard`: the overview payload carries access-log accounting: `access_events_generated`, `dropped_logs` and `dropped_logs_by_cause` (`queue_full`, `database_unavailable`, `crash_recovery`) for the reporting window, from replica heartbeats.
  Access events carry a per-replica sequence number; gaps in that sequence plus the by-cause drops account for every event a replica generated.
  `crash_recovery` is reserved and stays zero until the replay work lands.
