# Manage an application

Open **Applications** to see routing, TLS and default protection together. This replaces the former Proxy hosts inventory; existing `#proxy-hosts` and `#sites` bookmarks still open Applications. The underlying proxy-host API and configuration are unchanged.

Search by application name, domain or upstream. Use **Needs attention** to find enabled applications without active inspection, missing or expired certificates, certificates expiring within 14 days and upstream problems; applications without protection are named first. **Routing paused** filters disabled applications. Protection state comes from the server as described below; certificate and upstream issues are separate badges. These are configuration checks, not a public reachability or security assessment.

![Applications overview with routing, TLS, protection and attention items, using synthetic fixture data](screenshots/applications-overview.png)

[Application detail](screenshots/application-detail.png) · [Dark theme](screenshots/application-dark.png) · [Screenshot provenance](screenshots/README.md)

## Connect and verify

The empty inventory links to certificate issuance and PEM upload. **Add application** opens the existing configuration form, including **Test upstream** and the initial protection policy selector. New applications default to the built-in Observe baseline regardless of which administrator creates them; choose another policy in the selector to change that, or no policy when creating through the API with `initial_policy_id: 0`. Certificate issuance also retains **Connect site**, which fills in the issued certificate and domains.

After saving, open the application by name or choose **Open**. Review its public domains, upstream, certificate, client-IP source and component exemptions. Configure client DNS and listener ports, send a request, then choose **Refresh** to inspect recorded traffic. An empty request window does not establish whether the application is reachable.

## Understand protection

Each application shows one protection state computed by the server from the same policy selection, stacking and client-address rules the gateway uses. The browser displays that result; it does not calculate protection from policy mode labels. The five states are:

| State | Meaning |
| --- | --- |
| Protected | Every client scope is inspected and blocks attacks. |
| Watching | Every client scope is inspected, but nothing blocks. |
| Partly protected | At least one scoped client range is inspected and scopes differ, for example a blocking default with an observing range or an uninspected range. |
| Not protected | The application is enabled but no client scope has active inspection. Local rate limits, bot checks and similar settings do not count as inspection. |
| Off | The application is disabled. |

Inspection means managed signatures or policy rules are active in their effective mode. A policy labelled Block whose signatures run in Observe reports Watching. If a policy cannot be loaded or evaluated, the server reports the lower state with the reason instead of Protected. The reason and per-scope addresses, level and contributing policies appear with the state, so stacked and scoped policies are explainable without guessing from the top-level mode.

Protection totals above the list count Protected, Watching, Partly protected, Not protected and Off across the applications you may read. The totals sit in one left-aligned row that wraps when space is short. Each total is a link to Applications filtered to that state; the filter is held in the URL (`#applications?protection=unprotected`), is keyboard-operable and has a clear action. Scoped administrators only see and count applications inside their scope. At 700 px and narrower each application appears as a card with its name, protection state with reason and fix action, then routing and certificate badges and actions; the list never scrolls sideways.

![Applications showing all five protection states, totals and separate TLS and upstream badges, using synthetic fixture data](screenshots/protection-status/applications-all-states-1440-light.png)

[Dark theme](screenshots/protection-status/applications-all-states-1440-dark.png) · [820px](screenshots/protection-status/applications-all-states-820-light.png) · [390px](screenshots/protection-status/applications-all-states-390-light.png) · [Dashboard](screenshots/protection-status/dashboard-all-states-1440-light.png) · [Screenshot provenance](screenshots/README.md#protection-status-2026-12-25)

Certificate problems and upstream problems remain separate badges; they never change or hide the protection state. Routing Enabled describes saved routing configuration. Paused applications retain their settings but do not accept routed traffic. The status describes saved policy configuration evaluated by the server, not a per-replica loading acknowledgement or a guarantee every request receives every check. Body limits, rule conditions, exemptions and client identity still affect evaluation. Applications without policies show local bot/flood settings and link to standalone rules separately.

Eligible administrators can fix the common gaps from the state shown. **Start watching** assigns the baseline Observe policy to uninspected scopes (or fills only the selected uninspected scopes). **Start blocking** asks for confirmation and switches a watching policy to blocking when this application is its only user, or moves this application to a matching blocking policy when the observe policy is shared; if no matching blocking policy exists, the confirmation explains that the shared policy must be changed or a matching policy created. Users without permission to change policies see the state but no fix action. Every fix uses the normal policy API with permission, revision and audit checks; the page then shows the state returned by the server. See [policy stacking and shared policies](policies.md).

## Investigate and tune

**Recent traffic** shows this application's last 15 minutes and latest 20 recorded requests. Counts come from the existing dashboard API and retain its dropped-log warning. Upstream HTTP errors remain distinct from WAF blocks. A traffic-loading failure leaves saved settings visible and offers Retry.

Choose **View details** to inspect the recorded decision and policy revision. **Review current policy** opens the current policy, which may differ from the recorded version. Eligible managed detection rules offer **Draft exception**. This opens an unsaved scoped exception for that rule; no setting is changed until **Save policy**. Select a path prefix, parameter or verified client range and review every application sharing the policy before saving. The form preserves other current policy settings and uses the existing revision check to reject stale writes.

Scoring/control rules cannot use this shortcut. A changed signature set, removed policy or full exception list requires reviewing the current configuration. Missing request content is never reconstructed or automatically captured. See [request investigation](request-investigation.md) and [policy tuning](policies.md).
