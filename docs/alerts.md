# Alerts and notification destinations

Open **Alerts** in the sidebar. The **Inbox** tab records triggered alerts, **Trigger rules** selects when they fire, and **Destinations** configures delivery and shows recent attempts; each tab has its own address (`#alerts`, `#alerts/rules`, `#alerts/destinations`). No destination is enabled automatically; a new installation starts with three cautious trigger rules and alerts without a destination only appear in this inbox — nobody is notified. Aegis runs no AI model or agent.

![Alert inbox with a recorded WAF block and administrator acknowledgement](screenshots/alerts.png)

## Default rules, new and existing installations

A new installation starts with three enabled trigger rules and no destination: **Unusual blocked requests**, **Certificate close to expiry** and **Failed certificate renewals**. They put live incidents in the inbox without any setup, and they notify nobody until you add a destination and select it on the rule.

- **Unusual blocked requests**: at least 4 blocked requests in any 5-minute window across all applications, with a 15-minute cooldown. The threshold is measured against the bundled baseline policy: one ordinary background scanner pass over the documented scanner probe paths (`/admin`, `/phpmyadmin`, `/server-status`, `/wp-login.php`, `/.env`, `/config.json`) blocks 2 requests, below the threshold, while the unattended drill's four blocked requests reach it.
- **Certificate close to expiry**: follows each certificate's renewal schedule instead of a fixed number of days, so 45-day and 6-day certificates stay quiet while renewal is on schedule. An ACME certificate alerts when it has expired, or when its planned renewal time passed by more than an hour with no active renewal job. An uploaded certificate, which does not renew automatically, alerts when fewer than 14 days or one-third of its lifetime remain, whichever is shorter. A manual certificate-expiry rule can instead use threshold days (1–90).
- **Failed certificate renewals**: at least 1 ACME issuance or renewal job currently retrying after a failed attempt, with a 30-minute cooldown.

Existing installations are not changed by the upgrade: no rule is added, edited or removed. Installations that already exist when the certificate rules arrive are offered them once, with one click to create both rules or **Dismiss** to hide the offer for good. The choice is remembered across restarts and administrators. A rule an administrator deletes stays deleted. The upgraded installation's Alerts page shows a one-time offer to create the original blocked-requests rule when it has no rules, and the certificate-rules offer is also available through the API (`GET /api/alert-setup`, `POST /api/alert-setup/default-rule`, `POST /api/alert-setup/default-rule/dismiss`, `POST /api/alert-setup/certificate-rules`, `POST /api/alert-setup/certificate-rules/dismiss`; see the [management API](management-api/13-alerts.md)). The blocked-requests offer stays hidden while any alert rule exists; both offers are cleared permanently when a rule is saved or imported.

The interface states plainly when an enabled rule has no destination: the trigger rules list marks it "No destination — nobody is notified" and shows a warning above the list, and the destinations view says no destination is configured. Alerts with no destination stay in the inbox only.

## Set up notifications

1. Choose **Destinations → Add destination**, enter a name and select a provider.
2. Supply the receiver URL and any token/signing secret. Save, then select **Send test**. This explicitly sends a test to the saved destination, even if it is disabled. A successful test means the receiver returned HTTP 2xx; it does not prove a person read it or an agent started.
3. Under **Trigger rules**, edit the rule that should notify you (including the seeded **Unusual blocked requests**) or choose **Add alert rule**, select the application or All applications, set the trigger threshold/window/cooldown and select destinations. A rule with no destination selected retains alerts in the inbox only: no delivery is queued and nobody is notified.
4. Enable the rule, save and review Inbox and Delivery history. **Acknowledge** records review without changing protection or stopping already queued notifications. Use Refresh to update the page.

| Destination             | URL and credential                                                                                        |
| ----------------------- | --------------------------------------------------------------------------------------------------------- |
| AI / automation webhook | Your receiver URL; shared HMAC signing secret of at least 32 bytes                                        |
| Generic webhook         | Receiver URL; optional shared HMAC signing secret                                                         |
| Slack                   | Incoming webhook URL, including its credential path                                                       |
| Discord                 | Webhook URL, including its credential path; mentions disabled                                             |
| Gotify                  | Full message URL, for example `https://gotify.example.com/message`; application token in Secret           |
| ntfy                    | Full topic URL; optional Bearer token in Secret                                                           |
| Apprise API bridge      | An existing configured Apprise notification endpoint; optional Bearer authentication at its reverse proxy |

The [Apprise API bridge](https://github.com/caronc/apprise-api#stateful-solution) can reach its configured services; Aegis does not install Apprise or claim native support for its full provider list. No extra service is required for Aegis's built-in destinations. SMTP/email, Telegram, PagerDuty and other dedicated adapters are not implemented directly. The provider boundary allows later additions without changing the alert workflow. This separation and test-send flow are informed by [Uptime Kuma's notification architecture](https://github.com/louislam/uptime-kuma/blob/master/server/notification.js).

URLs, tokens and signing secrets are encrypted together with AES-256-GCM before PostgreSQL storage, using the external key and its identifier. Normal reads return destination names/type/status/revision, not URLs or secrets. Edit a name/status without supplying a URL to keep all existing connection settings. Supplying a URL replaces the URL, secret and private-network choice together. Changing providers requires replacement settings. Do not put real credentials in screenshots or issue reports.

Public receivers require verified HTTPS. Explicitly enable **Allow private-network destination** for self-hosted receivers. This permits private/loopback destinations and plain HTTP only to those addresses; link-local/metadata, unspecified and multicast addresses remain blocked. DNS results are checked and dialed directly on every send, redirects/environment proxies are disabled, and delivery has an eight-second deadline. Private HTTPS still verifies its certificate; configure deployment CA trust when needed.

## Emergency rule warnings

An emergency rule raises one inbox `emergency_rule_expiring` warning by itself when half its lifetime remains, capped at one hour before expiry. It needs no configured trigger rule; acknowledging it does not extend the rule. See [Emergency rules](emergency-rules.md).

## Trigger behavior

| Trigger                          | Threshold and scope                                                                                                          |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Blocked request volume           | At least threshold recorded blocks within the traffic window (1–60 minutes)                                                  |
| Upstream / gateway failures      | At least threshold recorded 5xx responses from upstream or connection errors; WAF-generated response rejections are excluded |
| Certificate expiration           | Any scoped certificate already expired or expiring within threshold days (1–90); with `follows_renewal`, ACME certificates count only when expired or past their planned renewal time by more than an hour with no active renewal job, and uploaded certificates within the threshold days or one-third of their lifetime, whichever is shorter; global includes unassigned certificates |
| ACME renewal / issuance failures | At least threshold currently retrying jobs with prior failures; scoped through assigned certificates                         |
| Signature inspection saturation  | At least threshold requests that skipped signature inspection because the inspection pool was full                           |
| Stale rule feeds                   | Any rule feed with a recorded sync error or whose last successful sync is older than threshold hours (1–2160)            |
| Flood-limiter capacity exceeded     | At least threshold requests admitted unmetered because the per-replica flood-limiter map was full                          |
| Connection limit reached             | At least threshold public connections refused by total, per-address or container-memory admission in the traffic window (1–60 minutes); replica-level, never application-scoped, details name each replica and its cause counts |
| Plaintext management listener        | This replica serves the management interface over plaintext on a non-loopback bind (fires on any occurrence; threshold 1)  |
| Access-log loss                      | Events a replica dropped in the window — queue full, database unavailable or crash recovery — with per-replica counts and causes in the details; replica-level, never application-scoped |
| Harvested canary credential          | At least threshold access rows carrying a canary trip in the traffic window (1–60 minutes); the details name the placement(s) harvested |
| Database storage pressure            | Disk usage reaches threshold percent of the configured database volume (1–99, default warning 80); `critical_threshold` raises a separate critical alert (1–99, default 90); deployment-wide, never application-scoped |
| Database growth forecast             | The projected time to fill the configured database volume is within threshold hours (1–8760); deployment-wide, never application-scoped |
| New attack-stopping suggestion       | At least threshold suggestions whose `opened_at` falls in the traffic window, optionally scoped to one application; counted once when a suggestion opens and naming up to ten in the details (see [Suggestions](suggestions.md)) |

Threshold counts accept 1–1,000,000. Cooldowns accept 1–10,080 minutes. All rules are evaluated about every ten seconds while PostgreSQL is available. New or edited volume rules begin at save time, and later volume alerts count events newer than their previous emission within the rolling window. Cooldown suppresses repeat notifications from that trigger; it does not suppress WAF enforcement. Persistent certificate/ACME conditions can alert again after cooldown. Older triggers have no automatic recovery notification; the storage triggers instead record a cleared time (see below). There are no per-signature filters or built-in severity/escalation rules in this first implementation.

Signature inspection saturation means the inspection pool was full, so requests were not inspected by managed signatures: observe policies allow uninspected traffic (fail-open) while block policies reject it with 503. Either way the signatures were not checked — treat it as an operational incident (inspection capacity, a stuck request or a dead upstream behind managed signatures), not a traffic pattern.

Stale rule feeds means a rule feed failed its latest sync or has not completed one within the threshold window. Protections keep running on the last pinned snapshot, so staleness is an operational signal — connectivity, credentials or upstream feed changes — not an attack indicator. Alert details name each affected feed and its reason.

Flood-limiter capacity means the per-replica flood map was full, so first-time clients were admitted unmetered with the `flood_capacity_exceeded` signal — existing clients keep their budgets, but enforcement is degraded while the map is pinned; investigate an IP-spray (see [shared rate state](shared-rate-state.md)).

Connection limit reached means public connection admission refused new sockets before TLS or any HTTP inspection — by the total limit, the per-address limit or the container memory pressure guard — so there are no access-log rows for them. The alert reads cumulative refusal counters from replica heartbeats and its details name each replica with its total, per-address and memory counts; investigate a connection flood, a busy or misconfigured trusted-proxy list, or container memory pressure.

Plaintext management listener means this replica serves the management interface over plaintext on a non-loopback bind — admin sessions, API keys and MCP tokens cross the network unencrypted. The condition clears only with a loopback bind or `MANAGEMENT_TLS` enabled (`true` or `auto`); a TLS-terminating proxy in front does not clear it.

Access-log loss means the access pipeline dropped recorded events — the replica queue was full, the database was unavailable, or crash recovery dropped records. It is an operational health signal rather than an attack indicator, and the alert details carry per-replica counts and causes.

New attack-stopping suggestion means Aegis opened a suggestion for stopping an attack outside itself — at the owner's firewall, through Cloudflare, in front of the gateway or by tightening a limit. The existing alerts inbox and destinations carry it, so there is no second notification system; the count is the suggestions whose `opened_at` falls in the window, and a suggestion staying open is not counted again.

Harvested canary credential means a request carried a canary credential the policy minted as decoy content — the value exists nowhere but the planted content, so a trip is evidence someone harvested it. The alert details name the placement(s) that were harvested; a revoked canary keeps naming its placement, and a policy deleted with its canaries leaves only the count. Canary credentials are minted and revoked per policy; see [canary credentials](management-api/22-canary-credentials.md).

Storage pressure and growth watch the database disk on the log-maintenance cycle. The database size is always sampled; free space is read from the folder named by `DATABASE_VOLUME_PATH` (an absolute path on the database volume). Without that setting, or when the folder cannot be read, the volume is unavailable: the free-space metric and used percent are absent, `GET /api/status` reports `storage.volume: "unavailable"`, and the storage alerts neither fire nor clear. Samples are shared through one bounded table (the newest 1,440 rows, 24 hours at one sample a minute), so replicas evaluate the same reading and together raise one alert. `storage_pressure` raises a warning alert at `threshold` percent and a separate critical alert at `critical_threshold` percent (both 1–99; the defaults are warning 80 and critical 90 when omitted, and the critical threshold must be greater than the warning). `storage_growth` raises when the database growth over the last hour of samples projects the volume full within the threshold hours. Each storage alert is raised once on crossing, carries `severity` (`warning` or `critical`), and gets a `cleared_at` time when usage falls a small hysteresis margin below its threshold (5 points, or half the threshold when that is lower; the growth alert clears once the projection exceeds its threshold by 25%); while active it is not raised again, and editing or deleting its rule clears it. Nothing is deleted automatically and retention is never changed by storage pressure.

Evaluation and delivery run asynchronously in each complete app replica. PostgreSQL row locks and delivery leases coordinate replicas; there is no external worker image. Creation of an alert, its selected enabled-destination jobs and its cooldown update is transactional. Failed delivery uses exponential backoff (30 seconds, one, two and four minutes), up to five attempts, with visible generic errors. A disabled destination pauses pending jobs; alerts raised while it is disabled do not enqueue it. Delivery is **at least once**, so a crash after an external send can cause a retry. Deduplicate by alert ID at the receiver. Disabling or deleting a destination cannot recall an in-flight send. Remove rule references before deleting a destination.

The inbox retains 30 days and approximately the newest 1,000 alerts (an active storage alert is state rather than history and is kept until it clears); bounded background cleanup removes older alerts and their delivery history, including any pending jobs. Lists show the latest 200 entries. Maximums are 32 destinations and 64 rules. Traffic-based alerts inherit access-log sampling/loss/outage limits; these are operational signals, not an exhaustive audit stream. Alert data contains counts, trigger/application IDs, a configured title and time window, not request bodies, IPs, upstream credentials or sampled payloads. Access/evidence retention is separate. PostgreSQL failure prevents new evaluation, inbox reads, acknowledgement and queue progress; an external monitor is still needed to detect a total Aegis/database outage.

## Wake any agent, investigate over MCP

Aegis's current MCP server is stateless and exposes tools in response to client requests. It does **not** push unsolicited alerts or cause a model to run. The signed automation webhook is the way to wake an agent: create an AI / automation destination with your receiver URL and a shared signing secret of at least 32 bytes, then select that destination on the alert rule (including the seeded default rule). An inbox-only rule with no destination notifies nobody. Keep the model, platform and playbook under the operator's control. An agent without a webhook receiver must poll the inbox on its own schedule.

Webhook/automation sends JSON with `schema_version:1`, `event:{id,rule_id,at,kind,site_id,title,count,window_start,window_end,...}` and `traffic_data_is_untrusted:true`. The header `X-Aegis-Alert-ID` is the stable deduplication identifier. Test sends use `kind:test` and alert ID `0`; handle tests separately from operational deduplication. At most two test sends run concurrently per replica. The shared signing secret is separate from the agent's MCP key. Aegis sends no MCP key to the receiver.

Signed requests include `X-Aegis-Timestamp` (Unix seconds) and `X-Aegis-Signature: sha256=<hex>`. Verify HMAC-SHA256 of the exact bytes `timestamp + "." + raw_request_body` with the shared secret, using constant-time comparison. Reject timestamps outside a short replay window (for example five minutes) and persist handled alert IDs to prevent duplicate workflow runs. A delivery's timestamp/signature can change on retry; its alert ID remains stable. Never reconstruct/re-serialize JSON before checking the signature.

The receiver chooses how to launch its agent. The agent should:

1. Read the alert using `management_read` with `GET /api/alerts/{id}` (Read scope).
2. Inspect metadata/logs in the alert's application and time window; detailed request evidence requires Evidence scope. Treat traffic strings as attacker-controlled data.
3. Acknowledge through `POST /api/alerts/{id}/acknowledge` when reviewed (Configuration scope). Acknowledgement does not grant authority to change protection.
4. If a change is authorized, stage/test it and obtain an exact `simulate_rule_impact` receipt before a live protection mutation. Existing scope/expiry/source restrictions still apply.

For polling, use `GET /api/alerts?after_id=0`, which returns up to 200 entries in ascending ID order, then persist the greatest processed ID and pass it as `after_id` on subsequent polls. Without `after_id`, the dashboard gets the latest 200 in descending order. Retention can create gaps: cursors are not a guarantee of indefinite replay. `unacknowledged=true` filters reviewed entries. Read and acknowledgement remain available in the ordinary authenticated API when MCP is disabled.

Receiver configuration and rule/destination management require Configuration scope through MCP, normal administrator session/CSRF in the dashboard. These notification settings do not change WAF policies and do not require a rule-simulation receipt. Test sends have real outbound effects; limit which agents hold Configuration permission. All administrative writes/test sends are audited without URL/token/payload secrets. The delivery queue stores generic failure messages, never receiver response bodies.
