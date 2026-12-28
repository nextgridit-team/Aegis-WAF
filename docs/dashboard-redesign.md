# Dashboard redesign — stage 1: task-flow audit and design plan

> **Design record.** The audit and plan below are a dated record of stage 1. Current interface behavior is described in [Applications](applications.md), [Dashboard](dashboard.md) and [Design](design.md).

Issue #248 stage 1. This document records the task-flow audit of the six operator jobs, the cross-cutting findings, and the design decisions the rebuild will follow: information architecture, design-system tokens, the accessibility target, the stack decision with its costs, and the stage plan. Nothing here changes behaviour; the rebuild issues are filed separately and built one area per PR after owner review.

Constraints honoured throughout: an operator console for this gateway (not a SOC dashboard); no regression in the CSP, session handling or recovery flows; agents and humans see the same facts — the UI may rename and reorganise, but it must not display anything the management API and MCP cannot return.

## Audit method

The audit walks the six jobs against the **built production bundle** (`internal/app/assets`, 646 KB `app.js` minified, 227 KB gzipped, 66 KB `style.css`), not a dev server. A Node harness (`tests/dashboard-walk.cjs`, kept as a manual tool — it is not one of the self-registering CI suites) serves the bundle over a local HTTP server and stubs the management API with synthetic fixtures using reserved documentation names (`portal.example.com`, `198.51.100.0/24`, …). For every step it records a full-page screenshot, the API calls the page made, unknown endpoints, console errors, and the landing page's Tab focus order.

Recording: 20 screenshots (committed under `docs/screenshots/redesign-audit/`), 0 console errors, 0 failed steps, 0 unknown endpoints across the walk. Numbers quoted below come from `walk.json` and the source. Recorded screenshots: [01 landing dashboard](screenshots/redesign-audit/01-landing-dashboard.png), [02 dashboard recent](screenshots/redesign-audit/02-dashboard-recent.png), [03 request details](screenshots/redesign-audit/03-request-details.png), [03b request dialog](screenshots/redesign-audit/03b-request-dialog.png), [04 draft exception seeded](screenshots/redesign-audit/04-draft-exception-seeded.png), [05 activity](screenshots/redesign-audit/05-activity.png), [06 applications](screenshots/redesign-audit/06-applications.png), [07 add application form](screenshots/redesign-audit/07-add-application-form.png), [08 application detail](screenshots/redesign-audit/08-application-detail.png), [09 policies](screenshots/redesign-audit/09-policies.png), [10 policy editor full](screenshots/redesign-audit/10-policy-editor-full.png), [11 policy access location](screenshots/redesign-audit/11-policy-access-location.png), [12 address objects](screenshots/redesign-audit/12-address-objects.png), [13 audit agent changes](screenshots/redesign-audit/13-audit-agent-changes.png), [14 policy history](screenshots/redesign-audit/14-policy-history.png), [15 agent access](screenshots/redesign-audit/15-agent-access.png), [16 system](screenshots/redesign-audit/16-system.png), [17 dashboard dark](screenshots/redesign-audit/17-dashboard-dark.png), [18 dashboard mobile](screenshots/redesign-audit/18-dashboard-mobile.png), [19 applications empty](screenshots/redesign-audit/19-applications-empty.png); tab order in [focus-order.json](screenshots/redesign-audit/focus-order.json).

## Task-flow audit — the six jobs

### Job 1 — add an application and get it protected

Path: Dashboard → **Applications** → **+ Add application** → modal *Connect an application* (Name, Domains, Upstream URL + *Test upstream*, *Trust a private upstream certificate*, collapsed *Upstream TLS*, Endpoint type, TLS certificate, Redirect HTTP) → Save. Screenshots: `06-applications.png`, `07-add-application-form.png`, `08-application-detail.png`, `19-applications-empty.png`.

![Add-application modal over the Applications list](screenshots/redesign-audit/07-add-application-form.png)

What works: the modal asks exactly the three routing facts an operator knows (name, domain, upstream); *Test upstream* gives early feedback; the empty state teaches the intended three-step arc (TLS → connect → verify).

Dead ends and confusing parts:

- **The form has no policy step.** The onboarding copy promises "choose an initial policy" during connect, but the form has no policy picker; a saved application lands in *Local application settings* ("Managed signatures require an assigned policy", `applications.ts:288`) until the operator separately opens the application and assigns one. Time-to-protect includes a step the UI never points to.
- **Endpoint type decides behaviour via a paragraph.** The four-sentence helper on inspection semantics (API/SSE/gRPC/WebSocket body inspection) is the only explanation of a consequential choice, at creation time.
- **The save button is below the fold.** At 1440×1000 the modal's footer is cut off; nothing signals scrollability.
- **Applications list shows three equal stat cards (3/3/3)** — "Applications", "Routing enabled", "Need attention" all read "3", so the cards carry no signal at a glance.
- **Red is the resting colour.** Until TLS is configured every row shows a red *Certificate unavailable* pill in two columns plus the attention card — alarm fatigue before anything is wrong.

### Job 2 — understand why a request was blocked

Path: Dashboard → *Recent requests* → **View details** → modal *Request #31*. Screenshots: `01-landing-dashboard.png`, `02-dashboard-recent.png`, `03-request-details.png`, `03b-request-dialog.png`, `05-activity.png`.

![Request-details dialog for a blocked request](screenshots/redesign-audit/03b-request-dialog.png)

What works: the detail dialog is the strongest screen in the console. It answers the question in order — decision (*Verification required*), request line, client identity (IP, fingerprint, IP objects), country/region, policy with revision, then component verdicts (network access, bot verification), custom rule results, managed signature matches, and retained evidence with capture states and expiry. The Activity page's request filter block is genuinely powerful (11 fields, saved searches, bounded CSV/JSON export).

Dead ends and confusing parts:

- **The investigation opens in a `<dialog>`, not a route.** No URL change, no deep link, no shareable state; the browser back button leaves the dashboard entirely. The dialog is also taller than the viewport and scrolls internally (the *Managed signature matches* section is clipped at the fold in `03b-request-dialog.png`).
- **Vocabulary shifts between screens**: *managed signature*, *rule result*, *signal*, and *engine control match* all appear on one screen; the recent-requests *Client* column mixes IP, address object, policy and matched rule IDs in one cell (visible in `18-dashboard-mobile.png`).
- **Errors are misattributed.** Any thrown error — including a client-side `TypeError` — renders as a red banner with the raw exception text ("Cannot read properties of undefined (reading 'signals')") and, at page level, as *"Workspace unavailable — Check the gateway's database connection"*. Meanwhile the header keeps its green *Gateway connected* dot. A JS fault is not a database fault; the console tells the operator to check the wrong thing (`main.ts:412`, `main.ts:896`).

### Job 3 — fix a false positive safely

Path A (from evidence): Request details → *Managed signature matches* → **Draft exception** → policy editor opens at *Signature protection*, seeded with the exact rule, path prefix and parameter, plus a scope summary line. Path B (generic): Policies → **Edit** → six-step editor → *Signature protection* → *Add scoped exception*. Screenshots: `04-draft-exception-seeded.png`, `09-policies.png`, `10-policy-editor-full.png`, `11-policy-access-location.png`.

![Policy editor opened from Draft exception, seeded with rule 942100 scoped to /search](screenshots/redesign-audit/04-draft-exception-seeded.png)

What works: the seeded exception flow is the best task flow in the product — evidence in hand, one click, the change pre-scoped, and a warning sentence ("Draft an exception only after reviewing a legitimate request"). The editor's six-step stepper (01 Policy basics … 06 Application assignments) with a status strip ("Block · honor configured actions · Signatures: block · flood on · anti-bot on · 3 applications assigned") is a sound structure.

Dead ends and confusing parts:

- **Blast radius is small print.** The exception edits a policy shared by three applications; that fact appears as footnote text and a status-strip count, not at the save decision.
- **Observe guidance is static.** "Start in Observe while tuning" is a helper sentence; nothing at save time offers a dry-run or observe-first path for the exception.
- **The editor is a modal** with the same no-URL/no-scroll-signal problems as request details; the form pane clips mid-section at 1000 px.
- **Helper text outweighs controls** in several sections — the audit read of the editor counted explanatory text roughly on par with interactive elements. System semantics live in UI copy rather than the docs.

### Job 4 — different policies for internal/VPN and external clients

Path: Policies → **Edit** → step 04 *Access & location* (block/allow address objects and CIDRs, geo) — plus Address objects (create the identities) — plus application detail → *Protection by client scope* (per-scope policy assignment, priorities, stacking) — plus *Application access* (who may reach the app at all). Screenshots: `11-policy-access-location.png`, `12-address-objects.png`, `08-application-detail.png`.

![Policy editor Access & location step](screenshots/redesign-audit/11-policy-access-location.png)

What works: the model is coherent once learned — address objects are reusable identities; policies reference them; scopes stack ("smaller priorities match first; assignments sharing a scope stack and compose; Observe caps blocking").

Dead ends and confusing parts:

- **Four surfaces answer one question.** "Can the office VPN bypass signature inspection?" is answered by a combination of Address objects, a policy's *Access & location* step, scoped exclusions in *Signature protection*, and per-scope assignments on the application. The walk crossed three pages to trace it.
- **Jargon carries the model**: *scope*, *priority*, *stacked*, *compose*, *component exemptions* — with the semantics compressed into one-line footnotes.
- **Application access vs address objects** are easy to confuse (both are "who can reach this").

### Job 5 — review and roll back what an AI agent changed

Path: **Activity** → *Administrative audit* table (actor `agent-key:3`, action `policy.saved`, resource `policy:7 revision 12`; Actor/Action/From/To filters) → **Policies** → *policy history* (revisions with actor and summary, per-revision **Restore**) → **Agent access** (MCP toggle, key table, scopes, revoke). Screenshots: `13-audit-agent-changes.png`, `14-policy-history.png`, `15-agent-access.png`.

![Activity page: administrative audit with agent-key actors beside human ones](screenshots/redesign-audit/13-audit-agent-changes.png)

What works: agent attribution is real and visible — `agent-key:3` vs `operator` in the audit table; policy history ties revisions to actors with summaries; Restore changes snapshots for current assignments and says exactly what it does not restore; the Agent access page explains scopes, one-time key display, hashing, expiry and source-address restriction plainly.

Dead ends and confusing parts:

- **Two surfaces, one question.** "What did the agent change on this policy?" is split between Activity (what happened) and the policy's history dialog (what to roll back), with no link between the audit row and the history entry.
- **`agent-key:3` is an ID, not a name.** The key is named *nudge* on the Agent access page, but the audit table shows the raw identity; correlating requires a manual cross-reference.
- **The keys table's *Status* column holds an action** (Revoke), not a status.
- **Rollback confirms via native `confirm()`** — functional but inconsistent with the design system.
- The MCP endpoint is displayed as `http://127.0.0.1:<port>/mcp` beside copy that "native management TLS is required for remote access" — a mixed message in one card.

### Job 6 — see capacity and health

Path: Dashboard (KPI cards, *System performance* CPU/RAM with per-replica expander, traffic chart, response statuses, bot & flood signals) → **System** (*Logs & retention* + logging status grid, *Rate-limit state*, *Prometheus metrics*). Screenshots: `01-landing-dashboard.png`, `16-system.png`.

![Landing dashboard: equal-weight panels and six KPI cards](screenshots/redesign-audit/01-landing-dashboard.png)

What works: the metrics are the right ones (requests/s, connections, in-flight, blocked/flagged, replica resources, dropped-log warning), replica heartbeats and per-replica resources exist, and the logging status grid is honest about SIEM export backlogs.

Dead ends and confusing parts:

- **No focal point.** Every panel has roughly equal visual weight; the six KPI cards in two rows read as a wall, and blocked/flagged counts do not visually separate from healthy traffic counts.
- **Health is split across two pages** (Dashboard vs System) with no summary of "is anything degraded?" anywhere.
- **The System page is a wall of settings and footnotes** — the logging card alone carries ~9 read-only stats and three explanatory paragraphs; at 1440×1000 the page needs ~1.4 viewports of scrolling.
- **"Gateway connected" is always green** in the header — even while a page beneath it renders *Workspace unavailable*.

## Cross-cutting findings

Each finding cites its evidence. F-numbers are referenced by the stage issues.

- **F1 — No visual hierarchy.** All panels/cards share one weight; no focal point on the dashboard or list pages (`01`, `06`).
- **F2 — Error taxonomy conflates faults.** Caught exceptions surface as raw text in a banner plus a page-level *Workspace unavailable / check the database connection* state, while the header says *Gateway connected* (`main.ts:412`, `main.ts:896`; reproduced during fixture bring-up on Address objects and System).
- **F3 — Deep work happens in modals.** Request details and the policy editor are `<dialog>`s: no URL, no back button, no deep link, internal scrolling, footer below fold (`03b`, `07`, `10`).
- **F4 — Icon semantics are exhausted.** The *activity* pulse icon serves six nav items (Dashboard, Agent access, Traffic, Activity, Alerts, System); *shield* serves brand + Rules + Policies + page notes; *globe* serves Applications and Address objects (`main.ts:225`).
- **F5 — Inter is declared but never shipped.** `style.css:2` lists `Inter` first with no `@font-face` and no font file in the bundle — every operator silently gets the OS fallback.
- **F6 — Refetch everything per navigation.** Every hash change re-fetches 8–19 endpoints (sites, certificates, ACME accounts/jobs, DNS credentials, address objects/groups, …); revisiting the dashboard re-fetches all 12; the dashboard additionally polls every 4 s. No client cache, no shared state (`walk.json` apiCallsPerPage).
- **F7 — Copy carries the system.** Helper paragraphs rival controls in the add-application form and policy editor; inspection semantics, budget sharing and scope stacking live in UI text (`07`, `10`).
- **F8 — Dark theme contrast is borderline in the quiet parts.** Muted footnotes, chart axis labels and the map's low-intensity shading read as the weakest contrast areas; the *Light mode* toggle pill is the lone light-coloured element in dark mode (`17`).
- **F9 — Mobile navigation is a scroll strip with no affordance.** At ≤760 px the sidebar becomes a horizontal `overflow-x: auto` strip of 14 items; the first three are visible and nothing indicates more exist (`style.css:1211`, `18`).
- **F10 — Tables on mobile wrap into tall stacks.** The recent-requests *Client* cell becomes a multi-line column mixing IP, object, policy and matched rule IDs (`18`).
- **F11 — Red is the resting state.** Every application row shows *Certificate unavailable* until TLS is assigned; the Applications stat triplet (3/3/3) adds no information (`06`).
- **F12 — Accessibility baseline is real but unverified.** A skip link exists, the theme toggle is labelled, focus order on landing is logical (skip → brand → nav → page actions; `focus-order.json`), native `<dialog>` provides focus trapping. But there is no automated check, no keyboard-complete acceptance flow, and no contrast audit; muted-text contrast is the known weak spot.

## Information architecture

Navigation regrouped around the six jobs, keeping every current destination reachable:

| Current nav | Proposed group | Jobs served |
| --- | --- | --- |
| Dashboard | **Overview** | 6 |
| Applications | **Applications** (list + detail, protection tab) | 1 |
| Traffic, Activity | **Investigate** (traffic, requests, audit trail, saved searches) | 2, 5 |
| Policies, Rules | **Policies** (policies, rules, feeds, signature sets, exceptions) | 3, 4 |
| Address objects, Application access, Agent access | **Access** (who/what can act: IP objects, app access, agent keys) | 4, 5 |
| Certificates, Certificate authorities | **Certificates** | 1 |
| Alerts | **Alerts** | 2 |
| System | **System** | 6 |
| Account | **Account** | — |

Naming pass (UI labels only — API and MCP contracts unchanged):

- *Managed signatures* → **Detection rules** (with the set name, e.g. "OWASP CRS")
- *Component exemptions* → **Bypass list**
- *Protection by client scope* → **Who gets which policy**
- *Agent key* audit actor `agent-key:3` → the key name with ID in a tooltip ("nudge (key 3)")
- *Activity* → **Audit & requests** (the page already holds both tables)
- Endpoint type paragraph → one-line plain summary + "Details" link into the help mirror

Principles: the landing Overview states "healthy / degraded / attention needed" first; every list page answers "what needs me now"; every detail page answers "what is this, what is it doing, what can I do next". No page exists that does not serve one of the six jobs.

## Design system — tokens

All values as CSS custom properties on `:root` and `[data-theme="dark"]`, replacing the current ad-hoc set. Tokens are the deliverable; exact hues may be tuned in stage 2, but the scale and naming are fixed here.

Colour (semantic, both themes):

```
--surface            page background              light #f7f9fa   dark #0d1418
--surface-raised     cards, dialogs               light #ffffff   dark #16202a
--surface-sunken     table headers, wells         light #eef2f4   dark #0a1014
--text-primary       headings, values             light #202d34   dark #e8eef2
--text-secondary     labels, table text           light #45585f   dark #b7c4cc
--text-muted         footnotes ONLY               light #5d7077   dark #93a3ac
--line               borders, dividers            light #d6dee2   dark #23313b
--accent             primary action (teal-green)  light #0b7a5c   dark #35c495
--accent-text        on-accent text               #ffffff / #06251b
--danger, --warning, --success, --info  (+ -tint backgrounds) for outcomes
--focus-ring         2px, --accent at ≥3:1 against both surfaces
```

Rules: `--text-muted` must clear 4.5:1 in both themes (the current dark footnotes are the violation); status colours are reserved for outcomes (blocked, flagged, degraded) — never decoration; one red element per resting screen unless something needs attention (kills F11).

Typography: `--font-sans` (Inter variable self-hosted **or** drop Inter and declare the system stack honestly — decided in stage 2; either way F5 is fixed), `--font-mono` for IPs, IDs, paths. Scale: 12 / 13 / 15 (body) / 18 / 22 / 28 px with 1.5 body line-height. Helper text ≤ 13 px and one sentence at rest; longer semantics move to the help mirror behind a "Details" link (kills most of F7).

Spacing and shape: 4 / 8 / 12 / 16 / 24 / 32 / 48 px; radius 8 px (cards) / 6 px (controls); two elevation levels (raised, dialog). Control heights 32 (compact) / 36 (default) / 44 (touch ≥24×24 target per WCAG 2.2). Motion: 150 ms (state) / 250 ms (panels), none for data updates, `prefers-reduced-motion` honoured.

Components and states: the console needs exactly — page header, stat, card, table (with caption), definition list, filter form, modal (transitional; see routing stage), drawer, badge/pill, button (primary/secondary/danger/subtle), toggle, select/input, toast, empty state, skeleton, inline error. **Every data-bearing component must ship all four states: loading (skeleton), empty, error (inline retry), loaded.** Error copy distinguishes "gateway unreachable" from "this section failed" and never prints exception text (kills F2 at the component level). Chart palette: six categorical hues ≥3:1 against both surfaces plus the blocked/allowed pair with non-colour redundancy (dash pattern) for colour-vision deficiency.

## Accessibility target

**WCAG 2.2 AA, keyboard-complete.** Concretely:

- Every task in this document completable with keyboard only, including the six-job acceptance flows below.
- 2.1.1 keyboard; 2.4.3 logical focus order; 2.4.7 visible focus; 2.4.11 focus not obscured; 2.5.8 target size ≥24 px; 1.4.3 text contrast ≥4.5:1 (≥3:1 large); 1.4.11 non-text contrast ≥3:1 (icons, borders, focus rings, chart lines); 3.3.1/3.3.2 form errors and labels; 4.1.2 name/role/value for every custom control.
- Dialogs keep native `<dialog>` semantics, labelled by their title, with focus return (already implemented — keep it).
- Live regions (`aria-live="polite"`) for async result toasts only, never for streaming data.
- Automated: `axe-core` run against the built bundle in one existing Playwright suite, wired into the CI suite list, blocking on serious/critical violations.
- Acceptance flows (the six jobs scripted keyboard-only in the browser suite): create-application to policy assignment; blocked-request investigation; seeded false-positive exception; internal-vs-external scope check; agent-change review and rollback; health check.

## Stack decision

Options considered against three costs the issue names — bundle size, the CSP, and supply-chain exposure:

| Option | Bundle delta | CSP fit | Supply chain | Port cost |
| --- | --- | --- | --- | --- |
| **Keep plain TS + esbuild** (chosen) | 0 | unchanged, trivially | zero runtime deps | none |
| Preact + htm | ~+13 KB gz | OK | 2 deps | ~14 modules, full rewrite of view layer |
| Lit | ~+18 KB gz | OK | 3 deps + decorators/tooling | same |
| React (+ bundler runtime) | +40–100 KB gz | needs care (no eval) | largest tree | same, plus suite rewrites |

**Decision: keep plain TypeScript + esbuild.** Reasons:

- The current bundle is already 646 KB minified / 227 KB gzipped for 10.4 k lines — the cost is the hand-written screens, not a missing framework; a framework adds kilobytes without removing them.
- The dashboard's runtime dependency count is **zero** (`web/package.json` dev-deps only: esbuild, TypeScript, Playwright). For a WAF's own console served behind a strict `default-src 'self'` CSP with no inline scripts, a dependency-free served artifact is a security property, not an accident. Every runtime dep would add transitive supply-chain review to every release.
- The existing Playwright suites select by `data-action`/IDs and survive a view-layer change only if the DOM contracts stay; a rewrite risks CI churn for no user-visible gain.

Cost of staying (accepted, mitigated in stages): no shared component abstraction — mitigated by a thin in-repo helper layer (typed `el()`/badge/field functions, target ≤300 lines) introduced with the token stage; XSS safety stays on `esc()` discipline — mitigated by keeping the helper layer's default-escape rule and an existing suite assertion. Bundle target for the rebuild: **≤ current 227 KB gzipped**, minified, no font over 100 KB (self-host Inter variable only if stage 2 chooses to ship it; otherwise remove the declaration).

## Stage plan

One follow-up issue per area, each shippable on its own, all `status:ready` in milestone v1.1. Stages 2–4 are unblocking and low-risk; 5–9 are the visible rebuild, in job order.

1. **Design tokens and theme** — introduce the token set, light/dark, fix F5 (ship Inter or drop it), muted-text contrast, focus-ring token. Touches `style.css`, `index.html` only.
2. **Error taxonomy and component states** — per-section error boundaries, honest gateway-vs-section copy, no raw exception text, consistent *Gateway connected* behaviour. (F2, F12 partly)
3. **Routed investigation and editing** — request details and the policy editor become hash routes: deep links, correct back/close, scroll document flow; modals remain only for quick confirms. (F3)
4. **Data layer** — shared per-page stores, cache with revalidation, single fetch per navigation, consolidated polling. (F6)
5. **Overview and health** — dashboard hierarchy: health verdict first, KPI consolidation, chart/map legibility, recent-requests redesign, System page restructure. (F1, jobs 1/6)
6. **Onboarding to protected** — policy step in application create, add-application form restructure, attention state semantics. (F11, job 1, `metric:time-to-protect`)
7. **Policy and exception editor** — full-page editor, blast-radius prominence at save, observe-first option for exceptions. (F7 partly, job 3)
8. **Access and scopes clarity** — address objects / scope assignment UX, naming pass, audit-to-history linking, agent names in audit rows. (job 4/5)
9. **Accessibility to AA** — the keyboard-complete acceptance flows, axe in CI, contrast audit, target sizes. (F12)

Each stage extends the browser suites for its changed flows, per the issue's stage-2 contract. `tests/dashboard-walk.cjs` stays available to re-record any job's flow and diff API usage after each stage.
