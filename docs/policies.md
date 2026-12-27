# Protection policies

Use **Policies** to create reusable protection and assign it to one or more applications. Each policy has Off, Observe or Block mode, independent bot/flood switches, configurable per-client and per-application flood budgets, and up to ten named rule groups. Group names are unique within a policy, 1–120 bytes, and cannot contain NUL bytes because they are recorded with rule outcomes in evidence. A group's optional path prefix and method list narrow all its signatures. The signature's own conditions and path prefix also apply.

Policy mode caps custom-rule enforcement: Off skips evaluation, Observe records matches without blocking, and Block honors each frozen rule's saved Observe or Block action. An Observe rule stays Observe inside a Block policy. If a different blocking rule or control rejects the same request, the request remains blocked and recorded rule results retain their individual actions.

**Rules** is one workspace with Signatures, Rule feeds and Signature sets tabs. [Managed signature sets](managed-signatures.md) can be selected directly in a policy. Create or import signature drafts there, then select them in policy groups. A published policy stores frozen copies: editing a native signature preserves its published copy. Policies can opt into automatic official-feed updates with **Follow official feed automatically**; other selections remain pinned. Check **Refresh selected rule snapshots from the library** and save to publish changes. Policy history restores protection and signature snapshots for current application assignments; it does not restore historical assignments. Revisions reject stale saves. Policies remain configured until explicitly changed or removed; standalone rule activation keeps its existing TTL behavior.

## Creating and editing a policy

Click the **?** beside a technical setting for a short explanation. **Read detailed explanation** opens the built-in glossary in a new tab and keeps this form open; [the same glossary](glossary.md) is available in the repository docs.

The editor has six sections, with navigation on the left on desktop and a scrollable section bar on smaller screens:

| Section                 | What to configure                                                           |
| ----------------------- | --------------------------------------------------------------------------- |
| Policy basics           | Name, description and Off / Observe / Block mode cards                      |
| Signature protection    | Managed set, sensitivity, body/response inspection and rule exceptions      |
| Bot & flood protection  | Feature switches, client/application budgets and selective CAPTCHA settings |
| Access & location       | Searchable address objects/groups, CIDR lists, allow behavior and countries |
| Targeted rules          | Community mitigations and application-specific native groups                |
| Application assignments | Default or client-scoped assignments and matching priority                  |

**API starting settings** provides an explicit Observe-mode starting point for REST/AI services. Allowed methods, extra allowed request content types and streaming inspection windows are policy settings under Signature protection; an explicitly configured method list is enforced natively by the gateway (block mode rejects disallowed methods with `method_not_allowed`, observe mode signals `method_would_block`) — it does not depend on CRS rule 911100 staying in the selected set. Host-profile method defaults remain managed-signature behavior. Connection, duration and idle limits are under Bot & flood protection. Routing, endpoint type and upstream certificate trust stay on the application. [API and stream behavior](body-inspection.md).

The preview explains the overall mode, including when Observe caps signature enforcement. Changes apply only after **Save policy** succeeds. A failed save keeps the editor and entered settings available for correction or retry.

Use the sliders for rates, burst allowances, suspicion scores, clearance duration, inspection limits and assignment priority. The adjacent exact-value field remains available for precise settings. Rate/burst scales are logarithmic to make both small and large budgets practical; other scales use ordinary numeric steps. Burst must be at least the sustained rate. Turning flood protection off preserves its configured limits. Opening a policy never rounds its values to the nearest slider position; custom sensitivity and exact byte limits remain intact until deliberately changed.

Under **Bot & flood protection**, **Endpoint rate overrides** adds tighter budgets for specific paths: each row sets a path pattern (prefix or exact, following scoped-exclusion path semantics: dot segments are removed and duplicate slashes merged before comparison, so `/./login` reaches a row saved for `/login`), a requests-per-second value, a burst allowance and a scope of per-client or site-wide. Rows are evaluated in order with the first matching pattern winning; a request matching no row uses the policy's normal client and application budgets, and the matched endpoint budget applies underneath both, so an override can only tighten a limit. The advanced JSON editor remains available; the server rejects unknown keys by name and caps the list at 32 rows.

Also under **Bot & flood protection**, **Deception traps** declares up to 32 decoy routes — paths no legitimate client requests, such as `/.env`, `/.git/` or `/wp-login.php`. Each trap row sets a path pattern (prefix or exact, the same scoped-exclusion path semantics as endpoint overrides) and optionally an HTTP method; the editor's **Load suggested starter list** offers an 11-entry list kept disjoint from the legitimate-traffic corpus the efficacy suite replays (a repository test fails if either file drifts into overlap). A request that matches a trap is answered by the gateway itself and never forwarded upstream, so the application never sees the probe; the answer is a decoy, not a block, and every hit records the `trap_path` signal and feeds [client risk scoring](client-risk-scoring.md) with the strong default weight 8 — one hit on a path nobody legitimate requests is a strong single-event indicator. The decoy itself is a standard 404 (default, because a plain 404 ends scans quickly), an empty 200, or a static HTML page of up to 4096 bytes served with `Cache-Control: no-store` (sticky content invites repeat probing but can hold an instrumented page). Bypass-listed clients never match traps — a bypass promises no interference — and the option is off unless the policy carries traps.

In **Access & location**, select objects/groups with searchable checkboxes and countries by name or two-letter code. Selected countries appear as removable chips; **Enter country codes directly** remains available. CIDR allow behavior explicitly chooses Geo-only bypass or all WAF protections. Blocking and allow-list order is unchanged.

Under **Signature protection → Signature exceptions**, use **Add scoped exception** and **Choose rules**, then narrow the exception by request path, parameter names and/or verified client ranges. Conditions combine as described in [Security tuning](security-tuning.md#false-positive-tuning). The advanced JSON editor remains available for API-oriented workflows. Global rule exclusions remain separate. For native groups, method chips cover common HTTP methods and **Other methods / exact list** preserves custom methods such as PROPFIND.

![Policy editor with flood controls and precise rate scales](screenshots/policy-editor-traffic.png)

## Sensitivity and reusable managed sets

New dashboard policies start in Observe with the latest loaded original signature set and **2 · Standard** sensitivity. The 1–5 control updates paranoia plus inbound/outbound thresholds; Standard is PL1/5/4. Editing those fields under **Advanced signature tuning** or **Body and response inspection** shows Custom when no preset matches. The slider leaves modes, inspection limits, exclusions and response inspection enablement alone. Aggressive and Maximum need careful false-positive tuning.

For a tailored detection subset, open **Rules → Signature sets → Create curated set**, select detections from one installed original CRS source and save. Required setup/scoring/enforcement helpers stay included. Choose the saved artifact from the policy's Signature set dropdown. **Apply to policy** preserves its existing settings and opens a different set in signature Observe; save explicitly after review. Each policy still references one managed set. Community mitigations and native groups remain separate controls.

Curated source/version/digest and selections are immutable. **Review upstream** identifies selected rules needing conservative file/shared-helper review, then opens a builder for a replacement artifact. Saving it does not replace published policy references. Sparse selections may not reach full-bundle anomaly thresholds; test legitimate and attack requests in Observe before enforcement. [Preset table, builder and review limits](managed-signatures.md#sensitivity-and-curated-sets).

## Managed-signature engines and posture sharing

Every replica compiles managed-signature engines on demand inside a per-replica **memory budget** (`MANAGED_ENGINE_MEMORY`, default 4 GiB, range 64 MiB–64 GiB) with least-recently-used eviction — there is no count limit, and no save is ever refused for capacity. An engine's key is the signature set, paranoia level and the engine-level body limits (plus media types and engine-level switches); mode (as capped by policy mode), thresholds, exclusions, scoped exclusions, allowed methods, allowed request content types and the streaming window are applied per transaction, so policies differing only in those share one engine. Stacked scopes compose their **merged** options (see [stacking and composition](#stacking-and-composition)) — a stacked site still costs exactly one engine for its signature inspection. The policy editor shows the engine memory budget, estimated resident bytes, resident engines, evictions and recompiles beside the signature controls and warns before saving a policy that would start a new configuration, naming the nearest reusable posture and the fields that differ; a warning that the active set would exceed the memory budget is guidance (evictions and recompiles under pressure) — the save still succeeds. [Measured compile scaling per engine](benchmarks.md#managed-signature-engine-compile-scaling-2026-11-16).

## Included baseline

**Baseline protection** ships with request-side CRS enabled in Block mode, paranoia level 1, anomaly threshold 5 and a 1 MiB body limit, and the bundled detection pack enabled. All shipped community mitigations are enabled; the multipart and Brotli delivery-path guards are technology-scoped, so they observe until the policy's `technologies` selection (or the application's own `technologies` labels) names the application's stack and enforce once it does. Bot and flood controls are off because their appropriate budgets vary by application. Requests above the body limit receive 413 when this policy enforces; the argument limit stays at its 1000-value default; tune upload-heavy applications before assignment.

Two built-in baseline policies are provisioned: **Baseline protection** (Block) and **Baseline protection (Observe)**. New applications start in Observe by default: creating an application without `initial_policy_id` assigns the Observe baseline atomically with the application, so a failed assignment creates neither the application nor the assignment. The create form preselects the Observe baseline; choose another policy there to override it, or send `initial_policy_id: 0` to create an application with no policy (existing tests and API callers that want local-only settings use that explicit value). Existing applications and their assignments are never changed by an upgrade. On an upgrade from a version without the Observe baseline, only the new built-in policy is added and left unassigned. The baselines can be edited, renamed or deleted, and provisioning will not recreate or overwrite them on restart. There is no fixed cap on custom policies in addition to the included baselines; scale is bounded by hardware, and the [managed-signature engine pool](managed-signatures.md) shares compiled engines across policies that differ only in per-transaction tuning.

The application list derives each application's protection state from the effective composed policies on the server, including scoped overrides and stacked assignments. One-click fixes use the normal policy API with the caller's permissions, current revisions and audit events: **Start watching** assigns the Observe baseline to uninspected scopes (individually or cloned when the baseline is shared), and **Start blocking** switches a solely used watching policy to blocking or moves the application to a matching blocking policy while leaving shared observe policies untouched. See [application protection](applications.md#understand-protection).

## External and internal traffic

Assign an External policy with **All other clients · default** first. Then assign an Internal or office policy to specific IPs/CIDRs with a priority of 0–9999. Smaller priorities match first. Every application using scoped policies must retain at least one default. Overlapping CIDR sets use priority rather than longest-prefix matching. At most ten assignments can be held by an application, and at most four policies may stack in one scope.

Client identity is resolved using the application's trusted proxy settings. A direct visitor cannot select an internal policy by forging forwarding headers. Missing or invalid identity from a trusted proxy is eligible only for the default scope. Selecting a trusted policy does not automatically allow traffic: its configured groups, mode and bot/flood protection determine the action.

## Stacking and composition

Assignments sharing one client scope — the same set of source CIDRs, or the default (all other clients) — **stack**: up to four policies compose into a single effective protection for that scope. Adding a second default no longer replaces the first; a second CIDR policy with the same source ranges joins the scope instead of competing on priority. Priority still orders scopes against each other (smaller values first) and orders the members inside a scope, with ties broken by policy id — the first member is the scope's **lead**, and access rows attribute the composed scope to the lead policy with per-rule provenance retained on each recorded rule result.

Composition happens **at compile time**: the snapshot build merges the stacked policies into one binding, so a request still runs a single evaluation pass and stacking does not multiply per-request latency. The managed-signature budget counts the merged configurations, and the composition rules are deliberate:

| Setting | Composed value |
| --- | --- |
| Policy, signature, response and community modes | Most protective wins (block > observe > off) |
| Signature set | Must be identical across enforcing members; mixed sets are rejected at save |
| Paranoia level | Maximum |
| Inbound/outbound thresholds, body and response limits | Minimum |
| Oversized body/response actions | Reject wins over process-partial |
| Allowed methods | Intersection |
| Allowed request content types | Intersection — a widened type survives stacking only when every member allows it |
| Rule exclusions and scoped exclusions | **Union** — deliberately widening, visible below |
| Application presets | **Union** — preset selections stack like exclusions |
| Streaming window | Smallest non-zero member value |
| Flood budgets, bot thresholds and risk budgets, connection limits | Most restrictive (minimum) among members enabling the control |
| Client risk mode | The tier ladder enforces only when a Block-mode member enforces it; a member in Observe or Off mode contributes its scoring settings like every enabling member but never raises the scope to enforcing |
| Bot, flood and empty-UA switches | Any member enabling the control enables it |
| Network block lists and block-selected countries | Union — block if any member blocks; block-selected countries union across the members enforcing Geo, since a member whose Geo is off contributes no countries |
| Unknown-country rule | Composes across the members enforcing Geo only, like the country lists — a member whose Geo is off contributes no unknown_country decision, so its saved setting is inert |
| Allow-selected countries | Intersection, matching CIDR allow lists — stacking only tightens the country allow surface |
| Network allow lists and CIDR allow scope | Intersection; the most protective allow scope (Geo-only bypass) among members that allow anyone wins |
| Custom rules and community mitigations | Union, de-duplicated by rule id — the first member selecting a rule owns its compiled group context and action |
| Endpoint rate overrides | Concatenated in member order; first matching pattern wins |
| Deception traps | Concatenated in member order with the lead member's decoy; a union past the 32-trap cap is rejected at save |

Two consequences deserve attention. **Exclusions union**: a stacked scope excludes every rule any member excludes, so stacking can widen the bypass surface beyond any single policy — the exclusions-union semantic is deliberately visible (the dashboard's signature browser and the simulation report show which policies compose a scope) rather than silent. **Mode composition**: an Observe member's rules keep their Observe action, but a Block member anywhere in the scope raises the scope's shared controls (flood, bots, signatures, methods) to Block.

A scope that fails to compose — mixed signature sets, an exclusion union over the 100-rule cap, endpoint overrides past 32 rows, deception traps past 32 after stacking, or allow-selected country lists with no country in common (their intersection would allow no client) — is rejected at save time naming the conflict (mixed signature sets name the contributing policies); the previous configuration keeps protecting traffic. `GET /api/policy-capacity` reports every application's scopes, the policies composing each, and the configuration each scope compiles to. Simulations through MCP report the same composition for candidate changes.

Assigned policies replace local bot/flood and standalone rule activation for that application. Applications without assignments keep existing local behavior. Headers, trusted proxies and component CIDR exemptions remain application settings. Flood budgets are per application and composed scope; trusted-policy traffic does not consume an external scope's budget. Local mode is per replica; optional Redis/Dragonfly mode coordinates counters across replicas. For a short-lived per-application block, use the [temporary block overlay](temporary-blocks.md), or attach a scoped native rule with an [emergency rule](emergency-rules.md); both apply on top of any assigned policy without changing its revision or rule selection. See [shared rate state](shared-rate-state.md).

Configuration and frozen signatures live in PostgreSQL and propagate through the normal two-second snapshot refresh. Requests select cached policies without database or model calls. Metadata logs identify the selected policy and version. Policy saves, assignment changes, deletion and rollback produce administrative audit events.

Native rules use deterministic matching and blocking; managed CRS uses its own anomaly scoring. Native weighted scoring and built-in AI policy generation are not implemented. External agents can propose and apply scoped, simulated changes through MCP.

## Configure the recent controls

- **Geo:** Edit the policy and expand **CIDR access and Geo blocking**. Set Geo mode, country-list behavior, country codes and unknown-location behavior. The Country database must be downloaded first. [Step-by-step Geo setup](geolocation.md#apply-geo-blocking-to-an-application).
- **Selective CAPTCHA:** enable anti-bot signals and **Challenge suspected bots with self-hosted CAPTCHA**. Tune the threshold, frequency and clearance window; Observe never challenges. API/SSE hosts block high suspicion with JSON instead of a browser challenge. Clearance does not bypass other protections. [Bot verification](bot-protection.md). Behavioural signals (session behaviour, endpoint sequences and bot reputation) are enabled per policy through the `bot_intelligence` object and stay off by default. [Bot controls](bot-protection.md#session-behaviour-endpoint-sequences-and-bot-reputation).
- **Response inspection:** use **Signature protection → Body and response inspection**. Response mode defaults Off. Web profiles buffer eligible bodies; SSE/streaming profiles inspect after delivery. Endpoint type/window belong to the application. [Inspection controls](body-inspection.md).
- **Visitor block responses:** Website denials and gateway errors render a small HTML page carrying the request's `X-Request-ID` correlation ID; optional per-application title/contact/reference lines are plain text, length-capped. API/SSE keep JSON errors. [Block response behavior](body-inspection.md#visitor-block-responses).
- **Shared budgets:** select the deployment-wide backend under **System → Rate-limit state**; policy rates still set the budgets. Local is per replica; optional Redis/Dragonfly is shared. [Backend setup](shared-rate-state.md).

MCP agents must simulate the exact protection mutation and provide a fresh `simulation_id`; dashboard administrators continue using session/CSRF authorization. Rules, CIDR lists and TLS configuration compile into a new snapshot before an atomic swap. Open requests keep their admitted configuration; new requests use the refreshed one. [Agent safety gate](agent-access.md#required-simulation-before-live-protection-changes) · [Reload behavior](architecture.md#atomic-reload-and-active-connections).

## Older rule set notice and one-step switch

After an Aegis upgrade, policies that were saved with the previous bundled OWASP CRS set keep that stored set. **Policies** shows a notice for each one with the policy's version and the bundled version, whether the newer set contains security fixes, and a **Review switch** step. Curated sets stay on their frozen source and the notice explains that their selected detections need an upstream review before switching.

**Review switch** first lists exclusions that no longer fit the new set, then shows the effect on the recorded traffic of the applications assigned to the policy: how many recorded requests were re-evaluated, how many would be newly blocked or newly allowed, how many are unknown, and what the records cannot show (request bodies, unrecorded headers and live rate state are not recorded). The switch itself is one step: it keeps sensitivity, limits, modes and fitting exclusions, drops the exclusions shown first, and a **Return** action restores the previous set and settings. Every switch and return is in the audit log, and agents use the same permission and simulation gate as other policy changes. The full API is in the [management API](management-api/17-policy-api.md#policy-rule-set-updates).

## Deception client-risk weights saved as zero

Earlier dashboard editors sent only five of the seven `client_risk.weights` keys, so policies saved with client risk enabled could store `trap_path` and `canary_trip` at 0 instead of the API defaults 8 and 100. The **Policies** page shows a notice for every such policy and says in plain words what the two signals do — trap-path weight scores requests to decoy routes legitimate clients never request, and canary-trip weight scores requests carrying a planted decoy credential — and that both are off now. Nothing changes automatically on upgrade or load.

- **Restore defaults** sets the two weights to 8 and 100 through the ordinary policy save, giving the policy a new revision, a history row and a `policy.saved` audit event.
- **Keep them off** leaves the stored spec and revision untouched and remembers the choice per policy, so the notice does not return after a restart or for another administrator; the decision is audited as `policy.client_risk_zero_kept`.
- The same choice is remembered when an operator resolves the zero weights through a normal policy save. A rollback to a zero-weight revision does not bring the notice back. `GET /api/policies`, `GET /api/policies/{id}` and MCP `list_policies` report `client_risk_zero_weights_notice`; the decision route is documented in the [management API](management-api/17-policy-api.md).

## Community mitigations

Edit a policy and use **Community mitigations** to enable or disable catalogue rules independently of native groups and CRS. Select **All available mitigations** or individual rules; search by CVE/name and inspect coverage/compatibility. Disabling preserves the selection for later re-enabling. Custom policies default off. The shipped baseline enables and automatically follows all official community mitigations. Its bundled rules protect before the first network sync; upgrades preserve other settings and assignments. Existing complete official selections migrate to following, while custom selections remain pinned. Rollback pins the restored version. Multipart and Brotli upload guards can reject legitimate traffic: review compatibility before assigning the baseline.

Published definitions retain feed revision/checksum/CVEs. Pinned selections preserve them on ordinary saves; **Refresh selected mitigation snapshots** adopts downloaded revisions. **Follow official feed automatically** applies new releases without a save. Selecting all alone captures only the current list. Existing catalogue rules in custom groups retain their group path/method scopes and also obey the community enable/selection controls. Native noncatalogue groups remain independent. **Community enforcement** offers Follow policy (the existing behavior), Observe and Block. Policy Observe or Off caps all three choices. Catalogue rules use this explicit setting, including catalogue rules in scoped groups; their source action is a safe import default. Existing community selections migrate to Follow policy without changing enforcement. **Rule feeds** manages subscriptions and read-only review. [Full workflow](rule-feeds.md).
