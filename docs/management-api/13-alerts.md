## Alerts and notifications

All routes below use the `/api` prefix and session/CSRF or the matching scoped MCP management operation.
`GET /alerts`, `GET /alerts/{id}`, `GET /alert-deliveries`, `GET /alert-rules` and `GET /notification-channels` require Read.
Notification/rule writes, test sends and acknowledgement require Configuration.
They do not require rule simulation.

- `GET /alerts?after_id=0&unacknowledged=true`: up to 200 alert objects.
  `after_id` selects ascending cursor order; absent selects newest first.
  Alert fields: `id,rule_id,at,kind,severity,site_id,title,count,window_start,window_end,details,acknowledged_at,acknowledged_by,cleared_at`.
  `severity` is present on storage alerts (`warning` or `critical`) and on automatic `emergency_rule_expiring` warnings; `cleared_at` is set when a storage alert's condition has recovered.
  An `emergency_rule_expiring` alert is written without a configured alert rule when an emergency rule enters its pre-expiry warning window (half its lifetime remaining, at most one hour before expiry), naming the application, rule and expiry time.
- `POST /alerts/{id}/acknowledge` with `{}`: persist reviewed status; idempotent state, audited invocation.
- `GET /alert-deliveries`: latest 200 delivery records with `id,alert_id,channel_id,status,attempts,error,next_attempt`.
- `POST /notification-channels`, `PUT /notification-channels/{id}`: `{name,provider,enabled,revision?,config?:{url,secret,allow_private}}`.
  Providers: `automation,webhook,slack,discord,gotify,ntfy,apprise`.
  Creation/provider changes require config; omission on edit retains encrypted settings.
  PUT requires current revision.
  Automation secret must be at least 32 bytes.
  Read fields: `id,name,provider,enabled,revision,has_config`; no URL or secret.
- `DELETE /notification-channels/{id}`: requires removing rule references first.
  `POST /notification-channels/{id}/test` with `{}` explicitly sends a saved-destination test, even if disabled.
- `POST /alert-rules`, `PUT /alert-rules/{id}`: `{name,enabled,kind,site_id,threshold,critical_threshold?,window_minutes,cooldown_minutes,channel_ids,revision?}`.
  Kinds: `blocked_volume,upstream_errors,certificate_expiry,acme_failure,inspection_saturation,feed_stale,flood_capacity_exceeded,connection_limit_reached,management_plaintext_non_loopback,access_log_loss,canary_trip,storage_pressure,storage_growth,suggestion_opened`.
  `site_id:0` means global.
  Counts 1–1000000, expiry days 1–90, feed-stale hours 1–2160, window 1–60 minutes, cooldown 1–10080 minutes.
  Flood-capacity counts `flood_capacity_exceeded` access-log signals in the window.
  Connection-limit-reached counts public connections refused by `total`, `per_address` or `memory` admission in the window from replica heartbeats and is replica-level (never application-scoped), with each replica's counts by cause in the details.
  Management-plaintext is a replica-level condition (never application-scoped, fires on any occurrence).
  Access-log-loss is also replica-level (never application-scoped) and fires on any events a replica dropped in the window — `queue_full`, `database_unavailable` or `crash_recovery` — with per-replica counts and causes in the details.
  Canary-trip counts access rows carrying a canary trip in the window and its details name the placement(s) harvested.
  `suggestion_opened` counts attack-stopping suggestions whose `opened_at` is in the window (`31-suggestions.md`), naming up to ten in its details, and does not count them again while they stay open.
  `storage_pressure` takes `threshold` and optional `critical_threshold` as percent of the disk in use (1–99; omitted thresholds default to warning 80 and critical 90, and the critical threshold must be greater than the warning): it raises a warning alert at `threshold` and a separate critical alert at `critical_threshold`, each once, and records `cleared_at` once usage falls a hysteresis margin below that threshold (5 points, halved below 10).
  `storage_growth` takes `threshold` hours to fill (1–8760) and uses the shared storage samples.
  Both storage kinds are deployment-wide (never application-scoped), do not fire or clear while free space is unavailable, and their `count` is the percent in use or forecast hours.
  PUT requires current revision.
  `DELETE /alert-rules/{id}` removes the trigger, preserving prior inbox/history records; editing or deleting a rule clears its active storage alert.
  A rule with an empty `channel_ids` list keeps alerts in the inbox only: no delivery is queued and nobody is notified.
  MCP stays stateless and never pushes an alert; configure the signed automation webhook and select it on the rule to wake an agent.
- `GET /alert-setup` (Read): returns `{default_rule_offer, default_rule, certificate_rules_offer, certificate_rules}`.
  `default_rule` is the cautious rule `{name:"Unusual blocked requests",enabled:true,kind:"blocked_volume",site_id:0,threshold:4,window_minutes:5,cooldown_minutes:15,channel_ids:[]}`.
  `default_rule_offer` is true only on an existing installation upgraded to schema 54 that has no alert rule and has not answered the offer; a new installation seeds the rule automatically and never offers it.
  `certificate_rules` lists the two certificate rules `{name:"Certificate close to expiry",enabled:true,kind:"certificate_expiry",site_id:0,threshold:14,window_minutes:5,cooldown_minutes:60,follows_renewal:true,channel_ids:[]}` and `{name:"Failed certificate renewals",enabled:true,kind:"acme_failure",site_id:0,threshold:1,window_minutes:5,cooldown_minutes:30,channel_ids:[]}`.
  `certificate_rules_offer` is true on an existing installation upgraded to schema 62 that has not answered the certificate-rules offer; a new installation seeds both rules automatically and never offers them.
  `POST /alert-setup/default-rule` (Configuration) with `{}` creates that rule, records the choice, audits `alert_rule.default_created` and returns `{id}`.
  `POST /alert-setup/default-rule/dismiss` (Configuration) with `{}` remembers dismissal for good, audits `alert_rule.offer_dismissed` and returns `{"dismissed":true}`.
  `POST /alert-setup/certificate-rules` (Configuration) with `{}` creates both certificate rules, records the choice, audits `alert_rule.default_created` for each and returns `{ids:[...]}`.
  `POST /alert-setup/certificate-rules/dismiss` (Configuration) with `{}` remembers dismissal for good, audits `alert_rule.offer_dismissed` and returns `{"dismissed":true}`.
  Each offer endpoint returns 409 when no offer is open.
  An upgrade never adds, edits or removes existing alert rules, and a rule an administrator deletes stays deleted.
  Alert rules accept `follows_renewal` (boolean) only on `certificate_expiry`: the rule then alerts ACME certificates only when expired or past their planned renewal time by more than an hour with no active renewal job, and uploaded certificates within the threshold days or one-third of their lifetime, whichever is shorter.

See [setup, provider credentials, HMAC verification, delivery guarantees and MCP workflow](../alerts.md).

