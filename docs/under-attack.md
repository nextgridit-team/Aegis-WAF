# Under attack switch

An application under attack can be made stricter with one switch. It works on top of the saved settings, it always has an end time, and it ends by itself.

![Application page with Under attack on, showing who started it, the reason, the end time, and Extend and End now buttons, using synthetic fixture data](screenshots/under-attack.png)

[Screenshot provenance](screenshots/README.md#under-attack-2027-01-01)

## Turn it on

Open an application and choose **Under attack**, or use the **Under attack** button next to an application on the Live page. Choose 15 minutes, 1 hour, 4 hours or a custom time from 1 minute to 24 hours, and add a reason if you like. The reason is shown as plain text everywhere.

Before it starts, Aegis shows how many visitors from the last 15 minutes it would slow down and, for a website, how many it would ask to complete the browser check. The estimate uses recorded traffic.

## What changes while it is on

- **Lower request limits.** Each visitor gets 5 requests per second with a burst of 30, and the application gets 100 requests per second with a burst of 400. Requests above those limits are refused with status 429.
- **The existing browser check for suspicious visitors of a website.** A visitor whose existing suspicion score reaches 25 is asked to complete the same browser verification used by bot protection. A visitor who already holds a valid clearance is not asked again. API and streaming applications get only the lower request limits, because programs cannot pass a browser check.
- **Nothing is raised.** The effective value is always the stricter of the saved value and the under-attack value, so an application that already has lower limits keeps them.
- **Saved settings do not change.** The switch never edits the saved policy or protection settings. It is a layer evaluated with each request, so ending it restores exactly the state before, including changes somebody saved in the meantime.
- **Rule matches keep their saved mode.** A watching application keeps watching: the switch does not start blocking rule matches.
- **Trusted addresses and exemptions keep working.** Trusted proxies still resolve the visitor, the bypass list still skips the request limits and the browser check, and network allow lists still apply.
- **Management pages and health checks are not affected.** The switch applies only to application traffic.

## While it is on and after it ends

A clear note on the dashboard, the application page and the Live page says who started it, why and when it ends. **Extend** moves the end time forward, up to 24 hours from now, and never shortens it. **End now** ends it at once.

All replicas start and end it together. It survives a restart. The end time is checked with each request, so it stops applying on time even when the database cannot be reached; the end alert, activity entry and summary are recorded when the database is available again.

After it ends, a short summary shows what it stopped: how many requests were above the lower request limit and how many were asked to complete the browser check. Starting and ending each create an alert in the alert inbox and an entry in the activity log.

## Management API

The same state is readable and changeable through the management API; see [Under attack switch API](management-api/36-under-attack.md). Agent keys are refused for these routes until a follow-up change defines their limits. Text inside requests is never a reason to turn the switch on.
