# Manage an application

Open **Applications** to see routing, TLS and default protection together. This replaces the former Proxy hosts inventory; existing `#proxy-hosts` and `#sites` bookmarks still open Applications. The underlying proxy-host API and configuration are unchanged.

Search by application name, domain or upstream. Use **Needs attention** to find enabled applications without active inspection, missing or expired certificates, certificates expiring within 14 days and upstream problems; applications without protection are named first. **Routing paused** filters disabled applications. Protection state comes from the server as described below; certificate and upstream issues are separate badges. A missing TLS assignment (HTTP only) or a certificate reference that cannot be loaded uses a neutral attention badge; an expired certificate keeps the danger badge. These are configuration checks, not a public reachability or security assessment.

![Applications overview with routing, TLS, protection and attention items, using synthetic fixture data](screenshots/applications-overview.png)

[Application detail](screenshots/application-detail.png) · [Dark theme](screenshots/application-dark.png) · [Screenshot provenance](screenshots/README.md)

## Connect and verify

The empty inventory links to certificate issuance and PEM upload. **Add application** opens a two-step form: **Connection** covers the name, domains, upstream (with **Test upstream**), endpoint type, TLS certificate and HTTPS settings; **Protection** covers the initial policy, local settings and advanced settings. The primary action remains visible at the bottom of both steps, and Continue validates the current step before moving on. New applications default to the built-in Observe baseline regardless of which administrator creates them and the policy selector states the selected mode's effect in one sentence; choose another policy to change that, or no policy when creating through the API with `initial_policy_id: 0`. Inline helper text stays to one sentence at rest, with a Details link into the built-in help mirror for the longer semantics. Certificate issuance also retains **Connect application**, which fills in the issued certificate and domains.

After saving, open the application by name or choose **Open**. The application page has four tabs, each with its own address: **Connection** (routing, TLS and client identity), **Field declarations**, **Protection** and **Recent traffic**. Review its public domains, upstream, certificate, client-IP source and bypass list. Configure client DNS and listener ports, send a request, then choose **Refresh** in the page header to inspect recorded traffic. An empty request window does not establish whether the application is reachable.

## Declare field content types

The application detail page has **Field declarations** for request fields whose content type you know. Choose **Edit declarations** to save a JSON list of at most 32 entries, each with a `path_prefix` starting with `/`, a `location` (`form`, `query` or `json`), a `field_name` and a `content_type` (`rich-text`, `markdown`, `shell`, `code` or `sql`). Each content type sets aside only its fixed rule families on that field: `sql` covers CRS 942 (SQL injection); `shell` and `code` cover CRS 930 and 932 (file access and command injection, and `code` never waives XSS); `markdown` covers CRS 930 and 932 plus 941100 and 941160; `rich-text` covers 941100, 941160, 932235 and 932370. Every other rule still counts, and the waived hits stay in the request's rule IDs and appear in `field_declaration_waivers` with the `field_declaration_waived` signal.

Filter and query expressions are a common `sql` example: a saved-view filter, an alert condition, a field mask or an issue-tracker search sends a value that is valid SQL grammar and is refused at the default threshold by libinjection (942100). Declare the field instead of exempting the rule for the whole policy:

```json
[
  { "path_prefix": "/api/views", "location": "json", "field_name": "filter", "content_type": "sql" },
  { "path_prefix": "/api/alerts", "location": "json", "field_name": "condition", "content_type": "sql" },
  { "path_prefix": "/tickets", "location": "query", "field_name": "jql", "content_type": "sql" },
  { "path_prefix": "/v1/projects/example/locations/-/jobs", "location": "query", "field_name": "filter", "content_type": "sql" }
]
```

A declaration covers only the named field, location and path prefix. No field is declared until you save one, so the default result does not change. Without a declaration these requests stay refused at the default threshold; SQL injection in every other field, placement or path stays blocked, and `sql` sets aside only CRS 942 on the declared field, so script markup or shell commands there still block. The assigned policy honours declarations unless `managed_signatures.declarations` is `off`, and `managed_signatures.declaration_content_types` narrows which content types are honoured. See [application field declarations](management-api/19-application-declarations.md) for the API, validation and the full mapping.

To see what a field of the application usually holds before declaring it, enable `field_learning` (`mode: observe`) for the application and read `GET /api/field-learning?site_id=`. Once an endpoint's field meets the configured sample and distinct-client floors inside the evidence window, `GET /api/field-learning/drafts?site_id=` lists draft declarations with their id, confidence, evidence and any attack-signature warning. Review a draft with `accept`, `edit` or `reject`: accepting or editing writes the declaration to the application's declarations, rejecting leaves them untouched, and every decision is recorded with who made it and audited. Nothing is applied until a draft is accepted. After acceptance, `GET /api/field-learning/drift?site_id=` reports drift without changing a declaration: a declared field whose dominant observed shape no longer matches its content type, and an observed field meeting the floors that no declaration covers.

## Understand protection

Each application shows one protection state computed by the server from the same policy selection, stacking and client-address rules the gateway uses. The browser displays that result; it does not calculate protection from policy mode labels. The five states are:

| State | Meaning |
| --- | --- |
| Protected | Every client scope is inspected and blocks attacks. |
| Watching | Every client scope is inspected, but nothing blocks. |
| Partly protected | At least one scoped client range is inspected and scopes differ, for example a blocking default with an observing range or an uninspected range. |
| Not protected | The application is enabled but no client scope has active inspection. Local rate limits, bot checks and similar settings do not count as inspection. |
| Off | The application is disabled. |

Inspection means detection rules or policy rules are active in their effective mode. A policy labelled Block whose detection rules run in Observe reports Watching. If a policy cannot be loaded or evaluated, the server reports the lower state with the reason instead of Protected. The reason and per-scope addresses, level and contributing policies appear with the state, so stacked and scoped policies are explainable without guessing from the top-level mode. The application's **Who gets which policy** panel groups the assigned policies by client scope, gives each policy's priority and component modes, and lists the detection-rule exclusions each policy carries: whole-rule exclusions for every client, and scoped exclusions with the path, parameters and client ranges they cover. When more than half of an application's newest requests carry a client address header that is not read as the visitor identity, from at most five source addresses, `protection_status` also carries an `untrusted_proxy` notice with the sampled counts and a hint to add the proxy addresses to trusted proxies with the header they set, because logs, country rules and flood limits then see the proxy, not the visitor (see [headers, trusted proxies and the bypass list](headers-and-cidrs.md)).

Protection totals above the list count Protected, Watching, Partly protected, Not protected and Off across the applications you may read. The totals sit in one left-aligned row that wraps when space is short. Each total is a link to Applications filtered to that state; the filter is held in the URL (`#applications?protection=unprotected`), is keyboard-operable and has a clear action. Scoped administrators only see and count applications inside their scope. When the content area is narrower than about 900 px the search field takes a line of its own at least 240 px wide, with the Show and Protection lists and the application count below it, and each application appears as a card with its name, protection state with reason and fix action, then routing and certificate badges and actions. Up to that width the cards sit side by side when they fit, and the page and list never scroll sideways at tablet widths.

![Applications showing all five protection states, totals and separate TLS and upstream badges, using synthetic fixture data](screenshots/protection-status/applications-all-states-1440-light.png)

[Dark theme](screenshots/protection-status/applications-all-states-1440-dark.png) · [820px](screenshots/protection-status/applications-all-states-820-light.png) · [390px](screenshots/protection-status/applications-all-states-390-light.png) · [Dashboard](screenshots/protection-status/dashboard-all-states-1440-light.png) · [Screenshot provenance](screenshots/README.md#protection-status-2026-12-25)

Tablet cards: [820 px light](screenshots/tablet-layout/applications-tablet-820-light.png), [1024 px light](screenshots/tablet-layout/applications-tablet-1024-light.png), [820 px dark](screenshots/tablet-layout/applications-tablet-820-dark.png), [1024 px dark](screenshots/tablet-layout/applications-tablet-1024-dark.png).

Certificate problems and upstream problems remain separate badges; they never change or hide the protection state. Routing Enabled describes saved routing configuration. Paused applications retain their settings but do not accept routed traffic. The status describes saved policy configuration evaluated by the server, not a per-replica loading acknowledgement or a guarantee every request receives every check. Body limits, rule conditions, exemptions and client identity still affect evaluation. Applications without policies show local bot/flood settings and link to standalone rules separately.

Eligible administrators can fix the common gaps from the state shown. **Start watching** assigns the baseline Observe policy to uninspected scopes (or fills only the selected uninspected scopes). **Start blocking** asks for confirmation and switches a watching policy to blocking when this application is its only user, moves this application to a matching blocking policy when the observe policy is shared, or creates a copy of the shared policy raised to Block named after the application and assigned to this application only when no blocking policy matches; the shared policy and the other applications do not change. The confirmation names the existing policy this application will move to, or the new policy it will create, before the click. While an application is watching, a warning notice at the top of the Applications list and dashboard says that attacks are recorded but not blocked yet and carries the same **Start blocking** button. Users without permission to change policies see the state but no fix action. Every fix uses the normal policy API with permission, revision and audit checks; the page then shows the state returned by the server. See [policy stacking and shared policies](policies.md).

## Label the application stack

The management API accepts optional `technologies` labels on an application (`POST /api/sites`, `PUT /api/sites/{id}`), for example `["php", "nodejs"]`: 1–64 bytes each, at most 16, no duplicates. Read them from `GET /api/sites` or `list_applications`, and select applications by label with `GET /api/sites?technology=php` or `list_applications` with `technology` — no policy spec is needed. A label set on the application decides the technology-scoped catalogue guards for its traffic, so one shared policy can protect a PHP and a Node.js application without each stack's guard matching the other. An application without labels keeps the assigned policy's `technologies` selection as its fallback. Updating an application with a PUT that omits `technologies` keeps its labels; an explicit `[]` clears them.

## Investigate and tune

**Recent traffic** shows this application's last 15 minutes and latest 20 recorded requests. Counts come from the existing dashboard API and retain its dropped-log warning. Upstream HTTP errors remain distinct from WAF blocks. A traffic-loading failure leaves saved settings visible and offers Retry.

Open a request row to inspect the recorded decision and policy revision. **Review current policy** opens the current policy, which may differ from the recorded version. Eligible managed detection rules offer **Draft exception**. This opens an unsaved scoped exception for that rule; no setting is changed until **Save policy**. Select a path prefix, parameter or verified client range and review every application sharing the policy before saving. The form preserves other current policy settings and uses the existing revision check to reject stale writes.

Scoring/control rules cannot use this shortcut. A changed signature set, removed policy or full exception list requires reviewing the current configuration. Missing request content is never reconstructed or automatically captured. See [request investigation](request-investigation.md) and [policy tuning](policies.md).
