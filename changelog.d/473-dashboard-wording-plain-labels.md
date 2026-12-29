---
category: Changed
title: Dashboard labels API values in plain words and uses application wording
---
- **Plain labels for API values.** Rule statuses and actions, audit actions, Agent API key permissions, notification delivery status, rule actions and results, emergency-rule and temporary-block statuses, certificate validity, geo source status, signature inspection state, and the network-access and bot decisions in request details now show plain words such as Allowed, Blocked, Observed, Draft, Policy saved, Delivered, not matched, and by policy. The raw value stays in the element title, filters and the recorded event JSON; an unknown value is shown as it is.
- **Counts and certificate expiry.** The policy list shows one group as 1 group and one rule as 1 rule. An expired certificate now reads Expired on <date> instead of 0 days remaining, a certificate on its last day reads Expires today, and a certificate that is not yet valid is labelled.
- **Application wording.** The dashboard says application instead of site in the Connect application button, the connected-application count, capture settings, the endpoint override scope option and the log-retention text. API field and value names are unchanged.
- **Shorter page notes.** The Rules, Certificates, Applications, Agent access and Alerts page notes are one sentence with a link to the matching help topic; the technical text moved into the detection-rule, certificate-renewal, application, MCP agent access and alert-destination help topics. Security warnings are unchanged.
