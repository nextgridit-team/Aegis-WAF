# Aegis WAF console design

Applications is the main inventory for connected workloads. Its overview separates routing, TLS and default protection, with search and attention filters. Each application has a bookmarkable detail page for client scopes, effective component modes, its bypass list and scoped recent traffic; its **Who gets which policy** panel groups the assigned policies by client scope and lists the detection-rule exclusions each policy carries. The add-application form is a two-step dialog (Connection, then Protection) with a fixed action bar, one-sentence helpers linked to the built-in glossary and a neutral attention badge for a missing certificate so red stays reserved for actions and outcomes. Policy editing and request investigation keep this application context. Request details (`#requests/{id}`) and the policy editor (`#policies/{id}/edit`, `#policies/new`) are bookmarkable pages that scroll with the document and return to the originating view on close; short forms and confirmations use the in-system dialogs. Request matches can seed an unsaved scoped exception in the current shared policy; a scope and explicit save are required. The existing evergreen palette and tables remain in use. See [Applications](applications.md) for state meanings and the complete workflow.

The console serves administrators bringing applications online. Its primary workflow is certificate first, application second. The signed-in landing page is Dashboard. Certificate onboarding and automatic issuance status live beside the certificate inventory, and policy editing states how many applications a save affects beside its save action, offering an Observe-first save choice when a scoped exception changes a Block-mode policy; confirmations use the in-system dialog rather than a browser pop-up, name the action and its target, and start focus on Cancel. Certificate authorities are a secondary destination. A new certificate request uses a single form (domains, email and Cloudflare API token, with advanced options for staging/custom authorities, HTTP-01 and naming); the CA account registers on submit with explicit terms acceptance. Successful issuance exposes Connect site with certificate and hostnames already selected.

The visual system supports light and dark themes with restrained evergreen accents. Every colour, type size, spacing step, radius, elevation and motion duration comes from one token set on `:root` and `:root[data-theme="dark"]` in `web/src/style.css`; the dark theme redefines tokens only, and the system font stack is used with no webfont downloaded. Data-bearing sections load independently and show a loading skeleton, an inline error with Retry on failure, their empty state, or their loaded content. Failures are classified as gateway unreachable, section unavailable, or a dashboard display fault; raw exception text is never shown, and the page-level **Workspace unavailable** state is reserved for a gateway that cannot be reached, with the header connection label agreeing. A compact persistent sidebar groups related pages by task (Traffic and Audit & requests, Policies and Rules, the Access pages, Certificates and Certificate authorities), with related pages shown as tabs inside their group and the header naming the current group and page; on mobile a single menu button opens the full navigation drawer, and dialogs fit the viewport. Data tables retain accessible horizontal scrolling.

All settings persist through the authenticated Go API and PostgreSQL. Issuance state polls every four seconds while the page is visible and no editing dialog is open. Forms preserve input on failure; authority changes invalidate prior terms acceptance. The interface distinguishes queued, issuing, retrying, valid, and expired certificates. Stored secrets are not returned by normal read APIs; newly created agent keys are shown once. A certificate is only described as ready after the backend reports valid material. Console reads share one in-memory store keyed by request path and filters: a value younger than the 15-second revalidation window is reused when navigating between pages, concurrent reads of the same endpoint share one request, a failed read is never kept, and any save or delete clears the store. The Dashboard poll and the Live page always read the gateway, and an explicit Refresh or Retry clears the store first.

Rules and Traffic extend the same sidebar, tables and dialog patterns. Rule editing starts with an application and simple field/operator/value conditions; JSON import/export supports structured proposals. Mode and expiry remain visible beside each rule. Test against evidence evaluates locally; deliberate activation, disabling and rollback are available from rule details. Traffic sampling is configured per application, is disabled by default, and names its field allowlists and retention limits explicitly. Audit & requests shows rule outcomes even when content capture is disabled.

## Status meanings

One shared status component (`web/src/status.ts`, styled as `.status` in `web/src/style.css`) draws every protection state, policy mode and request outcome on every page. Its table below is the single set of meanings; no page defines its own colour or wording for these statuses. Each status carries its own icon and text as well as its colour, so colour is never the only signal. Status text meets 4.5:1 contrast in light and dark themes.

Protection states (computed by the gateway for each application; see [Applications](applications.md#understand-protection)):

| Outcome       | Meaning                                                               | Colour                         | Icon              | Text               |
| ------------- | --------------------------------------------------------------------- | ------------------------------ | ----------------- | ------------------ |
| `protected`   | Every client scope is inspected and blocks attacks.                   | success (green)                | shield with check | Protected          |
| `watching`    | Every client scope is inspected, but nothing blocks.                  | warning (amber)                | eye               | Watching           |
| `partial`     | At least one client scope is inspected and scopes differ.             | warning (amber), dashed border | shield with alert | Partly protected   |
| `unprotected` | The application is enabled but no client scope has active inspection. | danger (red)                   | shield with cross | Not protected      |
| `off`         | The application is disabled.                                          | neutral                        | power             | Off                |
| `unavailable` | The protection state could not be computed.                           | neutral                        | alert triangle    | Status unavailable |

Health verdict states (the overview's first panel; derived from replica reporting, dropped logs, protection totals, blocked share and certificate state):

| Outcome    | Meaning                                                     | Colour          | Icon               | Text            |
| ---------- | ----------------------------------------------------------- | --------------- | ------------------ | --------------- |
| `healthy`  | Nothing on the view needs attention right now.              | success (green) | shield with check  | Healthy         |
| `degraded` | One or more warning items may need attention.               | warning (amber) | shield with alert  | Degraded        |
| `attention`| At least one item needs attention now.                      | danger (red)    | shield with cross  | Needs attention |

Policy modes (configuration on a policy or component; neutral square chips so a mode never looks like a request outcome):

| Outcome        | Meaning                                                         | Colour  | Icon  | Text    |
| -------------- | --------------------------------------------------------------- | ------- | ----- | ------- |
| `mode-off`     | Protection settings are kept, but the policy pauses protection. | neutral | power | Off     |
| `mode-observe` | Matches are recorded and traffic is allowed.                    | neutral | eye   | Observe |
| `mode-block`   | Configured rule actions are enforced.                           | neutral | lock  | Block   |

Request outcomes (what happened to one request; see [Request investigation](request-investigation.md)):

| Outcome                 | Meaning                                                                      | Colour          | Icon                 | Text                  |
| ----------------------- | ---------------------------------------------------------------------------- | --------------- | -------------------- | --------------------- |
| `allowed`               | Aegis let the request through to the application.                            | success (green) | check                | Allowed               |
| `flagged`               | A signal matched; the request was let through.                               | warning (amber) | flag                 | Flagged · allowed     |
| `watched`               | Aegis let the request in although a policy in Observe would have blocked it. | warning (amber) | eye                  | Watched only          |
| `verification-required` | The client must pass bot verification before the request continues.          | info (blue)     | shield with question | Verification required |
| `verification-passed`   | The client passed bot verification.                                          | info (blue)     | person with check    | Verification passed   |
| `blocked`               | Aegis stopped the request.                                                   | danger (red)    | circle with slash    | Blocked               |
| `upstream-error`        | Aegis let the request through; the application returned a server error.      | danger (red)    | server               | Upstream error        |
| `gateway-error`         | Aegis could not complete the request.                                        | danger (red)    | alert triangle       | Gateway error         |

The request detail heading uses the outcome of the same record, so a refused request opens with a red refused panel and a request that reached a failing upstream opens with Upstream error. One classifier (`requestOutcome` in `web/src/status.ts`) reads the record's block decision, recorded would-block classification (`observed`), matched signals, bot decision and response status for every surface: Dashboard and application recent requests, regional recent requests, the Live request log and request details. A request let in although a policy in Observe would have blocked it is Watched only everywhere, and that takes precedence when a signal also matched. Request lists mark upstream 5xx responses separately from WAF blocks. On the Live page the map uses the same success and danger colours for Allowed and Blocked traffic.

Certificate requests now use one form: domains, email, and Cloudflare API token. Let's Encrypt production and DNS-01 are the defaults. Saved account/contact and credential metadata are reused without exposing tokens. Advanced options contain staging/custom authorities, HTTP-01, and certificate naming. CA registration and credential persistence happen on submit, with inline progress and recovery of confirmed setup after errors. Terms remain explicit. The advanced authority/provider pages remain management tools rather than onboarding prerequisites.

Recent controls follow the same form patterns: per-host Website/API/SSE profiles, a collapsed **CIDR access and Geo blocking** section in policy editing, selective CAPTCHA settings and a separate System page for local/shared rate state and Prometheus discovery. System and Agent access inline forms are not replaced by general background polling while being edited. Native management remains separate from protected application listeners.

Suggestions are a page in the Alerts group beside Alerts. Each open suggestion is one card: its short sentence, the evidence numbers, the copy-ready addresses, ports and end time (or the prepared limit change), a link to the matching requests on Activity, and **Mark done** and **Dismiss** actions that ask for a reason. Decided suggestions sit below in one table with who decided and why. The list is the same data the management API and MCP return; nothing on the page changes traffic.
