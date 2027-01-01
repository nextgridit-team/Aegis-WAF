---
category: Changed
title: Raise the assigned rule limit to 10,000 distinct rules
---
- **More applications on the standard policies.** A workspace now holds up to 10,000 distinct assigned rules, shared by policy saves and configuration loads through one constant; each policy still holds at most 100 rules. Applications sharing a policy share its compiled rules, so 100 applications on the standard 100-rule policy count as 100 distinct rules instead of 10,000 instances, and the refusal above the limit names 10,000.
- **Tests.** Saving, loading and restoring 11 and 100 applications on a 100-rule policy, refusal with rollback of the next application, and the load refusal retaining the active snapshot for running traffic are covered.
- **Upgrade note.** A release before this change refuses to load a stored configuration above 1,000 assigned rule instances with `stored policy rule capacity exceeded`. A running replica downgraded with more than 1,000 instances keeps serving its last active snapshot and stops applying configuration changes; restarted with an expired or missing sealed recovery cache (24 hours), it fails readiness and answers public traffic with 503. Reduce assignments to the downgraded release's instance ceiling before downgrading, or upgrade back to a release that allows 10,000. [Update guide](docs/updating.md#assigned-rule-instances-10000).
