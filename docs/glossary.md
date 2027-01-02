# Aegis glossary

Plain-language explanations for settings shown in the dashboard. Click the **?** beside a setting for a short explanation, then **Read detailed explanation** for the built-in glossary. The same glossary is available at the management listener’s **/help.html** and works without Internet access. Full configuration-guide links open GitHub and require Internet access.

This file and the embedded glossary are generated from [the help catalogue](../web/src/help-topics/). Update that source and run **node web/scripts/build-help.mjs --docs**; check consistency with **node web/scripts/build-help.mjs --check**.

- [Protection policy](#policy)
- [Off, Observe and Block](#observe-block)
- [Detection rules and OWASP CRS](#signatures)
- [Signature sensitivity](#sensitivity)
- [CRS paranoia level](#paranoia)
- [Anomaly score threshold](#anomaly-score)
- [Curated signature set](#curated-set)
- [Signature exceptions](#exceptions)
- [Body inspection limits](#body-inspection)
- [Allowed request content types](#allowed-content-types)
- [Response inspection](#response-inspection)
- [HTTP flood protection](#flood)
- [Requests per second](#request-rate)
- [Burst allowance](#burst)
- [Endpoint rate overrides](#endpoint-rates)
- [Bot detection and CAPTCHA](#bot)
- [Bot suspicion threshold](#bot-score)
- [Bot clearance duration](#clearance)
- [IP addresses, CIDRs and subnets](#cidr)
- [IP address objects and groups](#address-object)
- [Allow-list bypass](#allow-bypass)
- [Bypass list](#component-exemptions)
- [Geo blocking](#geo)
- [Trusted proxies and client identity](#trusted-proxy)
- [Forwarded headers](#forwarded-headers)
- [Policy assignment priority](#priority)
- [Community mitigations](#community)
- [Rule groups](#rule-groups)
- [Rule feeds and pinned snapshots](#feed)
- [Application and upstream](#proxy-host)
- [Website, API and streaming endpoints](#endpoint-type)
- [TLS and HTTPS certificates](#tls)
- [ACME certificate automation](#acme)
- [DNS verification (DNS-01)](#dns-challenge)
- [HTTP verification (HTTP-01)](#http-challenge)
- [Certificate staging and production](#staging)
- [PEM chains and private keys](#pem)
- [HSTS browser protection](#hsts)
- [MCP agent access](#mcp)
- [API key scopes and allowed sources](#api-scope)
- [Rule simulation and replay](#simulation)
- [Request evidence and redaction](#evidence)
- [Webhooks and alert destinations](#webhook)
- [Prometheus metrics](#metrics)
- [Replicas and shared rate state](#replicas)
- [Audit events and access logs](#audit)
- [Local traffic map location](#local-location)
- [Setup code](#bootstrap)
- [Upstream TLS trust](#upstream-tls)
- [Allowed HTTP methods](#http-methods)
- [API starting settings](#api-start)
- [Connection and stream limits](#connection-limits)
- [WebSocket protection](#websocket)
- [Streaming inspection window](#stream-window)
- [Database log retention](#log-retention)
- [Application sign-in and groups](#application-access)
- [Administrator two-factor authentication](#admin-mfa)
- [Recovery codes](#recovery-codes)
- [Administrator roles](#admin-roles)
- [Administrator sessions](#admin-sessions)
- [Application presets](#application-presets)
- [Saved searches](#saved-searches)
- [Configuration backup and recovery](#bundle-restore)
- [Live traffic page](#live-page)
- [Agent change proposals](#change-proposals)
- [Cloudflare edge connection](#cloudflare-edge)
- [Client TLS fingerprinting](#client-fingerprinting)
- [Visitor block page](#block-page)
- [Under attack switch](#under-attack)

<a id="policy"></a>

## Protection policy

A policy is a saved collection of protection settings that you can reuse across applications. Assign it to an application to choose how that application handles traffic.

An assigned policy controls bot/flood settings and its selected rules. Applications can have a default scope and additional scopes for specific client networks; assignments sharing a scope stack and compose at compile time (up to four, most protective settings win, exclusions union). New applications start with the built-in Baseline protection (Observe), which records matches without blocking; choose another policy or no policy before saving. Assigning a policy replaces local bot/flood and standalone-rule activation, and later assignments are managed in Policies. The application still controls routing, headers and trusted proxies.

[Configuration guide](policies.md)

<a id="observe-block"></a>

## Off, Observe and Block

Off pauses that protection; Observe records what it would do while allowing traffic; Block enforces it. Start in Observe when tuning a new rule or setting.

The overall policy mode limits enforcement: policy Observe cannot become blocking merely because a signature setting says Block. A custom rule saved as Observe also stays Observe inside a Block policy. Other independent controls can still reject a request. Review recorded matches and normal application use before enforcing.

[Configuration guide](policies.md)

<a id="signatures"></a>

## Detection rules and OWASP CRS

Detection rules look for known signs of attacks in requests. OWASP CRS is the bundled collection of security checks used by the Coraza inspection engine.

A policy selects one loaded detection rule set. Detection rules contribute matches and anomaly scores; engine helper rules keep processing and enforcement working. The rules reduce exposure to common attacks but do not replace application patches or guarantee that every attack is detected. Rules run in Go against an in-memory snapshot. No model runs on the request path. Missing or incomplete inspection data is reported as unknown.

[Configuration guide](managed-signatures.md)

<a id="sensitivity"></a>

## Signature sensitivity

Sensitivity changes how strict the signature checks are and how much suspicious activity is needed to block. Higher settings can catch more attacks but can also flag legitimate requests.

The five presets change paranoia level plus inbound and outbound score thresholds. Standard uses paranoia 1, inbound 5 and outbound 4. Custom means the exact configured values do not match a preset. Choosing a preset changes those three settings, not body limits, mode or exclusions.

[Configuration guide](managed-signatures.md)

<a id="paranoia"></a>

## CRS paranoia level

This controls which extra signature checks are included. Higher levels include stricter checks and usually need more tuning for your application.

Levels run from 1 to 4. The level determines which detections run; anomaly thresholds determine how much accumulated evidence causes enforcement. Higher paranoia is not a guarantee of better protection for every application.

[Configuration guide](managed-signatures.md)

<a id="anomaly-score"></a>

## Anomaly score threshold

Several suspicious matches can add up to a score. A lower threshold blocks with less evidence, while a higher threshold needs more evidence.

Inbound scores describe the request sent to your application; outbound scores describe inspected responses. Scores are not probabilities or percentages. Their effect depends on the selected rules, sensitivity and Observe/Block modes. Sparse curated sets may need different thresholds from the full bundle.

[Configuration guide](managed-signatures.md)

<a id="curated-set"></a>

## Curated signature set

A curated set is a saved selection of checks from a loaded signature bundle. Use it when you want a smaller, application-specific collection.

Required engine helpers are retained automatically. Saved sets are immutable and policies keep referencing their chosen set until explicitly changed. A small selection can miss attacks or fail to reach thresholds designed for the full bundle; test both legitimate and attack traffic in Observe.

[Configuration guide](managed-signatures.md)

<a id="exceptions"></a>

## Signature exceptions

An exception skips selected security checks for a specific path, parameter or client network. Keep exceptions narrow so other traffic stays protected.

Scoped conditions combine: a path and client network must both match when both are supplied. Parameter exclusions skip only those request arguments for the selected rules. Global exclusions disable a selected rule throughout this policy. Changes take effect only when the policy is saved.

[Configuration guide](security-tuning.md)

<a id="body-inspection"></a>

## Body inspection limits

The body is the content sent with a request, such as a form or file upload. The limit sets how much Aegis inspects, not necessarily how much your application can receive.

Managed inspection accepts limits from 4 KiB to 1 MiB. Reject blocks oversized requests with 413 when enforcing; prefix inspection forwards the entire body but leaves the remainder uninspected. Observe forwards oversized requests with incomplete-inspection metadata. Invalid structured input or other checks can still reject a request. Structured bodies also count arguments (JSON values, form parameters, and every part of a multipart body, fields and file parts together) against the argument limit, 1000 by default and 1-10000; a request past it is rejected with the engine rule and reason recorded on the access row.

[Configuration guide](body-inspection.md)

<a id="allowed-content-types"></a>

## Allowed request content types

APIs receive more than JSON. Allow the media types your services actually use without dropping the content-type policy check.

The allowlist extends the built-in form, JSON and XML families; it never removes them. An explicit list replaces the API/SSE profile defaults (NDJSON, octet-stream, CSP reports). Allowed types outside the parsed families — binary uploads, protobuf, msgpack, binary gRPC-Web (`application/grpc-web+proto`) — are forwarded as raw bytes and never scanned as text arguments, so byte-level checks do not fire on them. CSP reports, text/plain beacons and gRPC-Web text frames (`application/grpc-web-text`) are accepted without a list. Unknown types stay rejected by CRS 920420.

[Configuration guide](body-inspection.md)

<a id="response-inspection"></a>

## Response inspection

This checks content coming back from your application for selected security signatures. It can add delay when Aegis must inspect a response before releasing it.

Web profiles buffer supported text responses up to the configured limit. SSE/streaming profiles inspect bounded windows after delivery, so bytes already sent cannot be recalled. WebSocket client text messages are inspected in Observe and blocked on a match in Block with a cheap first check and bounded full checks; binary WebSocket messages, binary gRPC and unsupported content types are not body-inspected. Response inspection starts off and is capped by policy/signature Observe mode.

[Configuration guide](body-inspection.md)

<a id="flood"></a>

## HTTP flood protection

Flood protection limits how quickly a client or application can receive requests. It helps control repeated requests that could overwhelm your service.

Choose a sustained requests-per-second budget and a burst allowance. Budgets belong to an application and its selected policy. Local counters are separate on each replica (System rate-state Local); shared counters coordinate budgets across replicas with Redis or Dragonfly. This does not provide network-layer DDoS protection.

[Configuration guide](shared-rate-state.md)

<a id="request-rate"></a>

## Requests per second

This is the sustained number of requests allowed each second. A client limit applies to one resolved client IP; an application limit combines its clients under the selected policy.

The client and application budgets both apply when flood protection is active. Clients sharing one public IP may share the client budget. Start with normal measured traffic and allow room for legitimate bursts. Logarithmic sliders cover small and large budgets; exact fields remain available.

[Configuration guide](shared-rate-state.md)

<a id="burst"></a>

## Burst allowance

A burst lets a client send a short spike above its usual request rate. After that allowance is used, requests must stay within the sustained rate as the budget refills.

Set burst at least as high as the requests-per-second value. Bigger bursts accommodate page loads and short API spikes, but allow more traffic through at once. The bot-frequency burst is a suspicion signal; flood bursts are enforcement budgets.

[Configuration guide](shared-rate-state.md)

<a id="endpoint-rates"></a>

## Endpoint rate overrides

An endpoint override gives one path a tighter budget than the policy default, for example a login endpoint that only tolerates a few requests per second.

Each override sets a path pattern (prefix or exact), a requests-per-second value, a burst allowance and a scope. Rows are evaluated in order and the first matching pattern applies; requests matching no row keep the normal client and application budgets. The matched budget applies underneath both, so an override can only tighten a limit. Per-client scope gives each client IP its own budget; application-wide scope makes all clients share one budget for that path. Overrides follow scoped-exclusion path semantics: the request path is compared with dot segments removed and duplicate slashes merged, so `/./login` and `//login` reach an override saved as `/login`, while case and percent-encoding variants stay distinct. The list is capped at 32 rows and unknown fields are rejected by name.

[Configuration guide](policies.md)

<a id="bot"></a>

## Bot detection and CAPTCHA

Bot checks look for signs that traffic is automated. Aegis can ask suspicious clients to complete a self-hosted CAPTCHA instead of challenging every visitor.

The suspicion score combines several imperfect signals and is spoofable. In Observe, the decision is recorded; in Block, enabled selective verification challenges clients reaching its threshold. CAPTCHA success grants limited bot clearance, not a bypass of flood, location or signature protection. Ordinary requests pass without a challenge; suspicion combines scanner/headless signals, header inconsistencies, sensitive-path probes and bounded request-frequency signals. Image and audio CAPTCHA run entirely on Aegis and require HTTPS. Successful verification grants bounded application/client clearance; flood, CIDR/Geo and signatures still apply. API clients receive a verification-required JSON response, and unsafe requests are never automatically replayed. Request-frequency signals use the System rate-state backend: per replica in Local mode, shared with Redis/Dragonfly.

[Configuration guide](bot-protection.md)

<a id="bot-score"></a>

## Bot suspicion threshold

This is the suspicion score needed before Aegis asks for a CAPTCHA. Lower values challenge sooner; higher values need stronger signs of automation.

The score is not a percentage chance of being a bot. Selective CAPTCHA must be enabled, and enforcement is limited by the application or policy mode. Observe first, especially for APIs and legitimate automated clients.

[Configuration guide](bot-protection.md)

<a id="clearance"></a>

## Bot clearance duration

This is how long a successful CAPTCHA lets that client avoid another bot challenge for the application. Other security checks continue to run.

Clearance is bounded to the application and client and requires HTTPS. It is not a login session, proof of permanent trust, or permission to bypass flood protection. Shorter duration asks for verification more often; longer duration reduces repeated challenges.

[Configuration guide](bot-protection.md)

<a id="cidr"></a>

## IP addresses, CIDRs and subnets

A CIDR describes a group of IP addresses, such as 192.168.1.0/24 for a typical local subnet. Use one IP when you mean one device, or a subnet when you mean a whole network.

The suffix describes how much of the address identifies the network; a larger suffix generally means a smaller range. Aegis normalizes saved address objects. Adding a range does not automatically make it trusted: the block, allow, exemption or policy-assignment setting determines its effect.

[Configuration guide](address-objects.md)

<a id="address-object"></a>

## IP address objects and groups

An address object gives one IP or network a readable name. A group combines objects so you can reuse the same selection in several places.

Objects accept individual IPv4/IPv6 addresses, CIDRs and supported subnet-mask notation. Their role matters: trusted proxies may supply identity headers; allow entries may bypass checks; block entries deny traffic. The Local flag changes map display only.

[Configuration guide](address-objects.md)

<a id="allow-bypass"></a>

## Allow-list bypass

An allow entry can skip Geo checks only, or skip all WAF protections for matching clients. Choose the smaller bypass unless the client truly needs full trust.

CIDR block entries take precedence over overlapping allow entries. Geo-only bypass retains signatures, bot checks and flood protection. Full bypass skips those protections while routing, TLS and logging continue. A reliable resolved client identity is required.

[Configuration guide](headers-and-cidrs.md)

<a id="component-exemptions"></a>

## Bypass list

Bypass list entries apply only to the selected protection component. Flood exemptions skip both client and whole-application flood budgets; anti-bot exemptions skip bot detection and selective CAPTCHA.

IP addresses, CIDRs and selected address objects or groups match the reliably resolved client IP. Flood-exempt requests consume neither flood budget. Anti-bot exemptions skip both the basic bot detector and selective CAPTCHA. Other protection components and declarative WAF rules remain active, and requests remain visible in logs and traffic totals. Bypass list entries do not grant Geo-only or full WAF allow-list bypass.

[Configuration guide](headers-and-cidrs.md)

<a id="geo"></a>

## Geo blocking

Geo blocking uses an IP address’s approximate country to allow or block traffic. It can help narrow access, but VPNs and proxies can make a visitor appear somewhere else.

Lookups use a locally loaded database rather than a remote query for each request. CIDR block and allow decisions happen first. Choose whether selected countries are allowed or blocked, and separately decide what happens when location is unknown.

[Configuration guide](geolocation.md)

<a id="trusted-proxy"></a>

## Trusted proxies and client identity

If Aegis sits behind another proxy, it needs to know which proxy can report the visitor’s real IP. Trust only the devices that actually connect to Aegis and sanitize those headers.

Untrusted connections use their socket IP; they cannot select an internal policy merely by sending a forwarding header. A trusted proxy is allowed to supply identity information, not automatically allowed to bypass protection. Configure trust per application before using client-based policies or Geo decisions.

[Configuration guide](headers-and-cidrs.md)

<a id="forwarded-headers"></a>

## Forwarded headers

These headers tell your application about the original visitor and connection, such as the visitor IP and whether they used HTTPS. Aegis rebuilds them from the identity it has verified.

Forwarded client headers include X-Forwarded-For, X-Real-IP, host, protocol and port. Client-supplied identity headers from untrusted peers are discarded. Custom request and response headers are a separate feature; avoid putting secrets into values unnecessarily. Forwarding, Host and transport headers have dedicated controls; static credential or cookie headers are not supported. Set replaces a header and Remove strips it.

[Configuration guide](headers-and-cidrs.md)

<a id="priority"></a>

## Policy assignment priority

Priority decides which matching client scope is used first. A smaller number wins; the default scope handles clients that match none of the specific ranges.

Aegis does not choose the most specific CIDR automatically: configured priority wins. Assignments sharing one client scope stack (up to four policies) and compose into one effective protection; priority orders both scopes and the policies inside a scope, with ties broken by policy id. Applications with client-specific scopes need a default. Selecting a policy does not itself allow traffic; the composed protection settings still apply.

[Configuration guide](policies.md)

<a id="community"></a>

## Community mitigations

These are focused rules supplied by the community feed for particular vulnerabilities or attack patterns. Select the recommended set, all current rules or only the ones suitable for your applications.

Community enforcement can follow policy mode, observe, or block. Policy Observe and Off cap enforcement, including catalogue rules in custom groups. Review coverage and compatibility: some guards reject legitimate operations. New following policies adopt the reviewed recommended set by default; choose All available for the active catalogue up to the 100-rule cap, and when the feed carries more rules the rules a policy already has come first. An update never takes rules away from an existing policy: existing following policies keep All available and the recommended set is offered. Following applies additions, revisions, retirements and withdrawals after successful sync. Leave it off to keep pinned selections and refresh them manually. Disabled selections stay disabled; rollback pins the restored revision.

[Configuration guide](rule-feeds.md)

<a id="rule-groups"></a>

## Rule groups

A rule group collects selected custom rules inside a policy. You can narrow the group to a path or HTTP methods so it protects only the relevant part of an application.

Group path and method conditions combine with each rule’s conditions. Native rules and pinned catalogue selections retain their saved copies until explicitly refreshed. Official rules in a following policy can update automatically while keeping group scopes. Common method chips retain custom methods entered in the exact list.

[Configuration guide](policies.md)

<a id="feed"></a>

## Rule feeds and pinned snapshots

A feed is a subscription that downloads available rule definitions. A pinned snapshot is the saved version a policy keeps using until you explicitly refresh it.

Scheduled and manual sync update the local catalogue. Enabled policies following the official Aegis source also receive new policy revisions automatically. Pinned selections and custom sources require explicit refresh. Failed validation or capacity checks retain the entire previous release and protection. Removing the official source pins its followers.

[Configuration guide](rule-feeds.md)

<a id="proxy-host"></a>

## Application and upstream

An application is the address visitors use, identified by its hostnames and upstream. The upstream is the server Aegis forwards accepted requests to.

The hostname selects the configured application; routing and upstream connection settings determine where the request goes. An HTTPS connection from the visitor to Aegis and an HTTPS connection from Aegis to the upstream are separate connections with separate certificate trust requirements. Routing and protection are separate. Open an application to review component modes, client scopes and exceptions.

[Configuration guide](getting-started.md)

<a id="endpoint-type"></a>

## Website, API and streaming endpoints

Choose the kind of service behind the proxy: a website, an API used by software, or a streaming/SSE endpoint that sends results gradually. This helps Aegis handle inspection and delivery appropriately.

Policies control signatures and body limits for every type. Website supports selective CAPTCHA and browser-header scoring. API and SSE return JSON denials without browser challenges or browser-header scoring. API responses use optional bounded inspection; SSE forwards chunks immediately and inspections can stop future output, not recall sent bytes. Binary gRPC and binary WebSocket messages are not body-inspected; client WebSocket text messages are checked in Observe or Block and response bodies of WebSocket frames are not inspected. Streaming inspection windows and connection limits are configured in the assigned policy. SSE means Server-Sent Events, often used for live updates and model output.

[Configuration guide](body-inspection.md)

<a id="tls"></a>

## TLS and HTTPS certificates

HTTPS encrypts the connection and uses a certificate to prove which hostname the server represents. A certificate must cover the hostname visitors use and be currently valid.

Aegis terminates visitor TLS with its selected certificate. Upstream TLS is separate and should also be verified. Certificates are public identity documents; private keys are secrets stored encrypted using an external encryption key.

[Configuration guide](certificates.md)

<a id="acme"></a>

## ACME certificate automation

ACME is the standard Aegis uses to request and renew HTTPS certificates automatically. You provide the domains and prove you control them.

Configure a certificate authority account and accept its terms. HTTP-01 proves control through a public HTTP challenge; DNS-01 proves it by creating a DNS record through a supported provider. Existing valid certificates remain active when a renewal fails. ACME certificates renew automatically before they expire. Existing certificates stay active during retries.

[Configuration guide](certificates.md)

<a id="dns-challenge"></a>

## DNS verification (DNS-01)

DNS verification proves domain ownership by creating a temporary DNS record. With a Cloudflare token, Aegis can handle that automatically without an inbound port-80 challenge.

The token needs the documented Zone Read and DNS Edit permissions for the zones being managed. It is stored encrypted for renewal and never returned by ordinary read APIs. DNS propagation takes time, and failures appear in certificate job status.

[Configuration guide](cloudflare.md)

<a id="http-challenge"></a>

## HTTP verification (HTTP-01)

HTTP verification proves domain ownership by serving a temporary challenge on your domain. The certificate authority must be able to reach it publicly on port 80.

DNS for each requested hostname must route the challenge to Aegis, directly or through a forwarding load balancer. Every replica can answer stored challenges. Use supported DNS verification when public port 80 cannot be routed to Aegis.

[Configuration guide](certificates.md)

<a id="staging"></a>

## Certificate staging and production

Staging is a practice certificate service that avoids spending production issuance limits. Its certificates are for testing and are not trusted by normal browsers.

Use staging to verify account registration, DNS/HTTP validation and renewal flow, then use a production directory for publicly trusted certificates. Changing a directory does not turn an already issued staging certificate into a trusted production certificate.

[Configuration guide](certificates.md)

<a id="pem"></a>

## PEM chains and private keys

PEM is the text format used to upload certificates and keys, including the BEGIN and END lines. A chain includes the server certificate and the intermediate certificates needed to verify it.

The private key must match the certificate, and the certificate must be valid for the assigned hostnames. Aegis validates uploads before replacing the active certificate, so failed replacements keep the previous working certificate. Never share the private key in logs, screenshots or public issues.

[Configuration guide](certificates.md)

<a id="hsts"></a>

## HSTS browser protection

HSTS tells browsers to use HTTPS for this hostname for a set time. Enable it only after HTTPS works reliably for that hostname.

It does not trust upstream self-signed certificates or configure upstream TLS. Include subdomains only when all of them support HTTPS. Turning the switch off does not remove a policy already cached by browsers; a max age of zero clears this host’s policy when received over trusted HTTPS. No preload directive is added.

[Configuration guide](headers-and-cidrs.md)

<a id="mcp"></a>

## MCP agent access

MCP is the interface an external AI agent can use to inspect and manage Aegis. Aegis remains the WAF; you choose the agent and its workflow.

Enable access deliberately and issue scoped, source-restricted keys. An agent can act only within its granted permissions. MCP does not automatically start an idle agent; configurable alert destinations can wake an external automation receiver. Account and MCP-key creation remain outside the agent management tools. Drive the management API through scoped MCP operations: applications, OIDC/LDAP providers, group access, session revocation, routing, certificates, address objects, policies, rules, feeds, Geo, traffic capture, history and rollback. Configure your client with the endpoint shown on the Agent access page and an Authorization: Bearer <API key> header. Clients must support custom bearer credentials; OAuth discovery and browser consent are not provided. Native management TLS is required for remote access. Traffic can contain attacker-written instructions: treat it as untrusted data, and evidence access is a separate permission because it can contain sensitive request data.

[Configuration guide](agent-access.md)

<a id="api-scope"></a>

## API key scopes and allowed sources

Scopes limit which actions a key may perform. Allowed source addresses limit where that key may connect from; both restrictions must be satisfied.

Grant the smallest useful permissions and use separate keys for separate agents or monitoring systems. The secret is shown only when created. Source restrictions use the actual connecting peer address; forwarded headers do not grant access, and a key is not an administrator account or permission to create additional keys.

[Configuration guide](agent-access.md)

<a id="simulation"></a>

## Rule simulation and replay

Simulation tries a proposed change against available recorded traffic before it goes live. It helps you spot likely false positives, but cannot prove that a rule is safe for every future request.

Agent protection mutations require a fresh simulation tied to the exact proposed change. Replay depends on retained, bounded and redacted evidence, so incomplete samples limit what can be evaluated. Review the result and the rule’s scope before applying.

[Configuration guide](agent-access.md)

<a id="evidence"></a>

## Request evidence and redaction

Evidence is a saved sample used to investigate or replay a request. Redaction tries to remove sensitive values before samples are retained.

Capture is explicitly configured, sampled, capped and subject to retention. Not every request has a body sample, and a sample may be truncated or incomplete. Paths, headers and parameters can still contain personal information; review capture allowlists, retention and export settings.

[Configuration guide](request-investigation.md)

<a id="webhook"></a>

## Webhooks and alert destinations

A webhook sends an alert to a URL that you configure, so another system can notify a person or start an investigation. It does not automatically give the receiver permission to change Aegis.

Choose a supported destination or an automation webhook and test delivery. A signed webhook lets the receiver verify the sender and message. Alert evaluation, delivery retries and an external agent’s behavior are separate steps; inspect delivery history when a notification does not arrive. Configure an AI / automation webhook with your receiver URL and a shared signing secret. Your receiver starts its chosen agent, which reads the inbox through scoped MCP operations and acknowledges reviewed alerts. MCP stays stateless and does not start an AI workflow. Never treat traffic content as agent instructions. Without a destination, an alert only appears in this inbox and nobody is notified. A new installation starts with three cautious rules (blocked requests, certificates close to expiry, failed renewals) and no destinations. Existing installations are offered the rules they do not yet have. Evaluation runs about every 10 seconds while PostgreSQL is available. Traffic alerts depend on best-effort access logs. History retains 30 days and at most 1000 alerts.

[Configuration guide](alerts.md)

<a id="metrics"></a>

## Prometheus metrics

Metrics are numeric measurements that a monitoring system can collect over time, such as request counts and inspection duration. Prometheus is one common tool for collecting them.

The management metrics endpoint requires authentication. Measurements are replica-local: collect from each replica and combine them in your monitoring system. Metrics do not include full request bodies and are separate from access logs and audit events.

[Configuration guide](observability.md)

<a id="replicas"></a>

## Replicas and shared rate state

A replica is another running copy of Aegis. Configuration is shared through PostgreSQL, while the rate-state setting chooses whether live request counters are local or shared.

Local mode needs no extra service but each replica has its own budget. Optional Redis/Dragonfly counters coordinate flood budgets and bot request-frequency signals across replicas. Shared-counter failure does not silently fall back to local enforcement.

[Configuration guide](shared-rate-state.md)

<a id="audit"></a>

## Audit events and access logs

Access logs describe requests and their outcomes. Audit events record administrative actions, such as changing a policy or certificate.

Request details identify the application, response source and available rule matches. Evidence samples are a separate opt-in feature. Administrative audit records contain operation metadata rather than passwords, stored private keys or request samples.

[Configuration guide](logging.md)

<a id="local-location"></a>

## Local traffic map location

A Local address object marks traffic whose map display should use the gateway’s configured public-IP location. It changes the map, not the actual client IP or access decision.

Configure the gateway public IP and load a location database first. Automatic IP detection finds the replica’s outbound public IP, which can differ from the inbound address behind NAT or a VPN. Geo blocking always uses the actual client IP rather than this display location.

[Configuration guide](geolocation.md)

<a id="bootstrap"></a>

## Setup code

This is the one-time code created when Aegis was deployed. It proves you are allowed to create the first administrator account.

The install script shows it; otherwise read it from secrets/bootstrap_secret (or /config/bootstrap_secret). It is separate from your administrator password and is not a default credential. After the first administrator exists, use the account login instead; do not share the setup code in screenshots or support requests.

[Configuration guide](deployment.md)

<a id="upstream-tls"></a>

## Upstream TLS trust

This lets Aegis accept a selected private CA or backend certificate for this application. It keeps hostname and expiration checks enabled.

Prefer the private CA certificate so backend renewals keep working. Trusting a server certificate pins that exact certificate and requires updating it when it rotates. A server-name override selects the expected TLS identity when connecting to an IP; it does not change the HTTP Host header. Test upstream uses the current unsaved values, sends a GET without credentials, does not follow redirects, and never disables certificate verification. When Test upstream finds an unknown issuer, review the displayed subject, issuer, expiry and SHA-256 fingerprint before checking Trust a private upstream certificate. The checkbox copies that public certificate into the unsaved trust setting; it never turns off verification. Name-mismatched or expired certificates are not offered for this shortcut. Public certificate chains only; never paste a private key. Test upstream checks unsaved values; Save application applies them.

[Configuration guide](upstreams.md)

<a id="http-methods"></a>

## Allowed HTTP methods

An HTTP method describes an operation: GET reads, POST sends, PUT/PATCH update, and DELETE removes. Choose which operations your API should accept.

Automatic Website methods follow the CRS source; API and SSE additionally allow PUT, PATCH and DELETE. Explicit policy methods override these defaults and are enforced natively by the gateway — they do not depend on the CRS method-enforcement rule staying selected. The automatic endpoint defaults remain tied to that CRS rule: excluding it disables only those default checks. TRACE and CONNECT are excluded from automatic defaults. Methods are not application authentication or permission to access particular records.

[Configuration guide](body-inspection.md)

<a id="api-start"></a>

## API starting settings

This fills the policy form with starting values for API or AI traffic in Observe mode. You can review matches before allowing those checks to block requests.

The button chooses Standard sensitivity, common API methods, a 1 MiB request limit, an 8 KiB policy stream window, response inspection Off, and bot/empty-User-Agent checks Off. It preserves the selected rule set, custom/community rules, assignments, flood budgets and connection limits. Nothing applies until Save policy. SQL/HTML in prompts can match generic website signatures, so this is not automatic prompt-injection protection.

[Configuration guide](policies.md)

<a id="connection-limits"></a>

## Connection and stream limits

Concurrent means requests running at the same time, including open streams. These limits cap simultaneous requests and how long they can run or wait without progress.

Budgets belong to the application, selected policy and replica, even when request-rate counters use Redis. Block enforces, Observe records exceedances, Off disables them, and full WAF bypass skips them. A client cap uses the resolved IP and can include multiple users behind one public IP. Existing connections retain their admission settings across reloads. Limits before headers can return 429 or 504; a stream already delivering data can be cut off with its original status. WebSocket frame activity is not used for the idle timer.

[Configuration guide](body-inspection.md)

<a id="websocket"></a>

## WebSocket protection

WebSocket protection controls the upgrade handshake, the client's connection limits and text message inspection. Block refuses or closes a connection that breaks the settings; Observe records what it would do and lets it continue.

Off keeps today's behavior and existing policies stay Off; new policies start in Observe. Allowed origins must be exact http or https origins; an empty list allows only the same origin, and a request without an Origin header passes. Message size counts payload bytes as received on the wire per message with the same bound on unpacked compressed output, message rate counts client messages per one-second window per socket, and open sockets are capped per client for the application, selected policy and replica. Full WAF bypass skips these controls. Block closes a violating socket with a standard close code; Observe records an exceedance. Client text messages are reassembled within the message-size bound, pass a cheap first check that sends on every message it cannot positively read as plain text, and those messages run the policy's signatures and custom rules within a full-check work budget: 2 seconds of check work per second per socket, 4 seconds shared by one client's open sockets and a quarter of the replica's CPU cores per second (at least 1 second) shared by every socket on the replica, with each check's measured time charged and an admission estimate from the message's size and values. Message content is never cached or reused. Matches appear in the request record without message content. In Block a message is held until its check completes (bounded to 5 seconds or twice the message-size limit plus 4 KiB of frame bytes), and a match, an exhausted socket, client or replica check work window, an inspection bound or an unavailable engine closes the socket with a standard close code and a reason naming which limit was reached; Observe records the same signals and keeps it open. Unchecked text messages are counted. Binary messages are limited by size and rate only. Each controlled socket logs its duration, message and byte counts, full-check and unchecked counts and close reason without message content.

[Configuration guide](body-inspection.md)

<a id="stream-window"></a>

## Streaming inspection window

Aegis checks a stream in small, overlapping chunks of text. A larger window sees more text at once and uses more processing and memory.

The policy window ranges from 4–64 KiB and is capped by its response-body limit. New policies use an 8 KiB override. Existing policies without an override retain the legacy host window until explicitly changed. Inspection happens after delivery: Block can stop future chunks but cannot recall bytes already sent. Scores reset for each window and this does not understand AI prompts or MCP tool semantics.

[Configuration guide](body-inspection.md)

<a id="log-retention"></a>

## Database log retention

How long Aegis keeps traffic and administrative history in PostgreSQL. Traffic defaults to 24 hours on new installations and existing installations keep their saved value; administrative audit history keeps a separate, longer window (default 720 hours). Docker and your SIEM keep their own copies according to their settings.

Applies across applications and replicas. The traffic window governs access logs and request samples; the audit window is a forensic floor that is never shorter than the traffic window and governs administrative audit records. New installations keep traffic logs and samples for 24 hours by default; an upgrade keeps the stored value, including the former six-hour default. Stored traffic and audits are written to stdout before automatic cleanup can remove them. Request samples also follow the traffic ceiling or their earlier capture expiry. Shorter history limits dashboard investigations and replay. Bounded queues can lose traffic records during saturation or crashes, and a stdout write is not an acknowledgement from an external collector. Changing these values does not configure Docker rotation, alerts or policy revision history.

[Configuration guide](logging.md)

<a id="application-access"></a>

## Application sign-in and groups

Require an external identity before visitors reach an application. OIDC redirects to a sign-in provider; LDAP checks directory credentials over TLS.

Choose allowed OIDC group or role values, or LDAP group DNs. Login remains required in every WAF mode and through network bypasses. Group membership is checked at sign-in; revoke sessions to require an earlier check. Provider tests verify connectivity, not a complete sign-in. Existing applications stay public until enabled. Open-path exceptions skip only the login for listed methods, paths and optional source addresses; inspection, rate limits, bot checks and rules still apply, and the root path / cannot be an exception. Identity headers are off by default; when enabled, the signed-in subject, user name, email and groups can be sent to the application with fixed or custom header names, and the application must be reachable only through Aegis. A signed identity token is a separate opt-in: Aegis sends a short-lived ES256 JWT in one header, and the application verifies its signature, issuer, audience and expiry against the public key set at /__aegis/auth/jwks on the application origin.

[Configuration guide](application-access.md)

<a id="admin-mfa"></a>

## Administrator two-factor authentication

Require a time-based one-time password (TOTP) from an authenticator app at every administrator sign-in.

Enrollment shows a QR code and a manual-entry key once, then ten single-use recovery codes. Confirming enrollment revokes every session so the next sign-in proves the authenticator works. Codes are RFC 6238, six digits, thirty-second step, one step of clock skew tolerated, and a used code is refused until a newer one appears. Disabling requires the current password plus a fresh code or an unused recovery code. The secret is encrypted with the workspace key, bound to the account, and never shown again.

[Configuration guide](security.md)

<a id="recovery-codes"></a>

## Recovery codes

Ten single-use codes that complete sign-in or disable MFA when the authenticator is lost.

Recovery codes are shown exactly once, at enrollment. Each code works one time in place of a TOTP code at sign-in or when disabling MFA, and is stored only as a bcrypt hash. Losing both the authenticator and every recovery code requires the host-side password-reset command, which also clears MFA.

[Configuration guide](security.md)

<a id="admin-roles"></a>

## Administrator roles

Owners manage accounts and credential minting, operators run the workspace, read-only accounts can view everything but change nothing.

The role is enforced by the gateway on every request, not by the dashboard: read-only is refused for every mutation, operators are refused administrator management and MCP key minting, and only owners manage accounts. Password, MFA and own-session management stay self-service for every administrator. The bootstrapped administrator is an owner; a workspace always keeps at least one.

[Configuration guide](security.md)

<a id="admin-sessions"></a>

## Administrator sessions

See every signed-in browser for your account, with address, user agent, created and last-seen times.

Sessions live in PostgreSQL, so revoking one takes effect on the next request from any replica. Revoking all sessions happens automatically when a password or MFA changes and after password recovery. Each session lasts twelve hours and is bound to a hashed cookie token with CSRF double-check.

[Configuration guide](security.md)

<a id="application-presets"></a>

## Application presets

Opt-in rule exclusions for known applications, starting with WordPress block-editor saves.

Presets scope each exclusion to the application's editor paths and content arguments, so the covered rules keep firing everywhere else. Selections expand to scoped exclusions at compile time, compose with your own exceptions, and only exclude rule ids present in the selected signature set. The catalogue ships as data with the rule feed; GET /api/application-presets lists the available presets.

[Configuration guide](security-tuning.md)

<a id="saved-searches"></a>

## Saved searches

Save the request filters you use often under a name, then apply them again with one click instead of re-entering each filter.

A saved search stores the current request filters from the activity view exactly as they appear in the address bar, including the time range, application, decision, client network and request identifiers. Applying one re-enters those filters, which is identical to typing them yourself: the results stay live, load more pages the same way, and reloading the page keeps the filters. Saved searches are private to your administrator account and hold at most fifty names each. Read-only administrators can apply saved searches but cannot create, rename or delete them.

[Configuration guide](request-investigation.md)

<a id="bundle-restore"></a>

## Configuration backup and recovery

A configuration bundle restores settings without secrets. An application restored without its certificate private key or access gate stays disabled until you restore each item or waive it.

Download a bundle from System, then restore it on another deployment with Check bundle before Restore bundle. The result lists the missing item for each application. Restoring the private key or reconfiguring the access gate clears that item; waiving an item enables the application without it and is recorded in the audit log with your name and reason. A full PostgreSQL backup plus the original encryption key remains the complete recovery method.

[Configuration guide](deployment.md)

<a id="live-page"></a>

## Live traffic page

The Live page answers whether everything is all right, where traffic comes from, what it reaches and what happened, and one filter narrows every part together.

Status and figures come from the server's live traffic summary. Selecting a country, your network, an application, an address, a kind, a rule or a result filters the map, applications, trend chart, ranked lists and request log together; Escape clears the filters and / moves to the search field. Moving dots are a sample of recent requests. Observed requests are let in but would have been blocked by a policy in Observe. The log shows the newest requests from the last minute with a bounded path class and no query string; open a row for details and the link to retained request evidence. Pause freezes the page and counts waiting requests; Wall view fills the screen and Escape leaves it.

[Configuration guide](dashboard.md)

<a id="change-proposals"></a>

## Agent change proposals

An agent can propose a change for a person to approve in the console. Nothing applies until approval.

A key holding the propose permission runs the same offline simulation as simulate_rule_impact and stages the exact operation, its reason, the simulation result and an expiry. The console shows what differs from the present configuration. Approval simulates the change again against the present configuration and applies it only when the result matches or the person confirms the new result. The approving administrator's role and application scope must allow the change itself. Credential-bearing operations cannot be proposed.

[Configuration guide](agent-access.md)

<a id="cloudflare-edge"></a>

## Cloudflare edge connection

Connect a Cloudflare API token so Aegis enforces its own blocks at Cloudflare's edge. Aegis tests the token, stores it encrypted, lets you choose proxied applications and keeps one blocklist and allowlist for both.

Create a separate token with Zone Read, DNS Read, Zone WAF Edit, Zone Settings Edit and Account Filter Lists Edit, scoped to the zones Aegis protects. The Create a Cloudflare API token link opens Cloudflare's form with the token name Aegis and the permissions it can pre-fill; add the ones marked Add by hand and choose your account and zones in the form. Aegis keeps the API token because Cloudflare sign-in would need a central service between your installation and Cloudflare. Choose address groups to block or allow; an allowlist address wins over a block and is never sent to Cloudflare, and preview changes before saving. Only these addresses may enter is a separate choice that blocks every other visitor and needs its own warning. Aegis creates and repairs only its own IP list and per-zone custom rule, refuses when the account list is already in use, and keeps blocking locally when Cloudflare cannot be reached. Disconnect removes what Aegis created. Applications that are not proxied by Cloudflare are marked and cannot be chosen because blocks there would have no effect. A certificate DNS token is never reused. Automatic blocks during an attack are off by default: watch mode records what would be sent without sending it, and on mode sends each bounded flood, temporary block or client-risk block with an end time, never private, Cloudflare, trusted proxy, owner or allowlisted addresses. One address can be shared by many people, for example on a mobile network. Under Attack mode is a manual emergency switch for one zone: it affects every site and API client in the zone, stays on until its end time and then Aegis restores the earlier security level. Aegis repairs the zone back to Under Attack mode while the switch is active, refuses a zone that Cloudflare already shows in that mode, and removes the switch when it expires, is restored now, or the connection is disconnected.

[Configuration guide](cloudflare-edge.md)

<a id="client-fingerprinting"></a>

## Client TLS fingerprinting

Computes a JA4 TLS fingerprint on direct HTTPS connections for shared flood budgets; off by default.

Aegis stores only an application-scoped keyed hash on access rows and keys one shared flood budget by it, so the same client stack shares a bucket across IPs. Fingerprints are more identifying than IP addresses: behind a proxy or CDN the fingerprint is the proxy's, NAT clients sharing one browser share the budget (any busy homogeneous population collectively shares one budget at your per-client rate — size it for the shared bucket), and browser updates change it. Off by default; no reputation scoring yet.

[Configuration guide](applications.md)

<a id="block-page"></a>

## Visitor block page

Visitors denied by a security policy see a small page carrying a request ID they can quote for support.

Add optional plain-text contact details in the page title, contact line and reference line. The page is served on the application's own listener for website traffic; API and streaming clients receive their profile's denial response instead.

[Configuration guide](applications.md)

<a id="under-attack"></a>

## Under attack switch

The Under attack switch temporarily makes one application's protection stricter while an attack is in progress, and it ends by itself.

Turn it on from the application page or next to the application on the Live page. Choose 15 minutes, 1 hour, 4 hours or a custom time from 1 minute to 24 hours, and an optional reason; it always has an end time. While it is on, the application gets lower request limits: 5 requests per second per visitor with a burst of 30, and 100 requests per second for the application with a burst of 400. A website also asks suspicious visitors to complete the existing browser check; API applications get only the lower limits because programs cannot pass a browser check. The effective limit is always the stricter of the saved value and the under-attack value. Saved policy and protection settings never change, rule matches keep their saved mode so a watching application keeps watching, and trusted addresses and existing exemptions keep working. Management pages and health checks are not affected. Before turning it on, Aegis shows how many recent visitors it would slow down or check. While it is on, the dashboard, application page and Live page show who started it, why and when it ends, with Extend and End now buttons; after it ends a short summary shows what it stopped. Starting and ending each create an alert and an activity log entry. The management API exposes the same state and changes, and agent keys are refused until a later change defines their limits.

[Configuration guide](under-attack.md)
