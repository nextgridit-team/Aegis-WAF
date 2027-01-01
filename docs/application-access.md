# Application access

Application access requires an external identity before forwarding traffic to a protected application. It is independent of WAF inspection mode and network bypass rules. Existing applications remain public until access is explicitly enabled.

The two provider types are **OIDC** and **LDAP**. OIDC uses authorization code flow with PKCE, state and nonce; users sign in at their provider. LDAP uses an Aegis login form and a TLS-protected directory connection. Passwords and provider secrets are never returned by management reads or written to access logs. LDAP provides password authentication; use an OIDC provider when MFA is required.

## Management contract

All operations use the ordinary authenticated API and are discoverable through MCP `list_management_operations`, readable with `management_read` and executable with `management_operation`. Configuration reads never return secrets. Writes use optimistic `revision` checks. Provider and application changes invalidate existing sessions.

- `GET /api/identity-providers`: provider inventory, secret-presence flags and application assignments.
- `GET /api/identity-providers/presets`: OIDC, Authentik, Entra ID, Google, OpenLDAP and Active Directory setup templates.
- `POST /api/identity-providers`: create a provider.
- `PUT /api/identity-providers/{id}`: update settings and optionally replace its secret.
- `DELETE /api/identity-providers/{id}`: remove an unassigned provider.
- `POST /api/identity-providers/{id}/test`: bounded discovery/TLS or directory bind diagnostics.
- `POST /api/identity-providers/{id}/groups`: bounded LDAP group lookup; OIDC groups/roles are supplied through configured claims.
- `GET /api/application-access`: settings and setup status for each application.
- `PUT /api/application-access/{id}`: assign a provider and group restrictions to an application.
- `GET /api/application-sessions`: active sessions, optionally filtered by `site_id`.
- `DELETE /api/application-sessions/{id}`: revoke one session.
- `POST /api/application-access/{id}/revoke`: revoke all sessions for an application.

Provider configuration is separate from application authorization. A provider has `name`, `type`, `enabled`, `oidc` or `ldap` settings, optional `ca_pem`, a write-only `secret` and `revision` on update. Omitted/empty secrets preserve the stored value. Changing credential destinations requires supplying the secret again. Provider secrets are encrypted with the deployment key.

A configuration-bundle restore does not carry identity-provider or application-access settings, except open-path exceptions carried by version 3 bundles. A site header operation in a bundle that names a header the application's stored identity settings configure is refused on the dry run and the apply, with the same conflict message the dashboard save gives, and the whole import is rolled back. Version 3 bundles carry each application's open-path exceptions (`access_exceptions`); an import applies them only when the bundle says the source required access and the target already has an enabled access gate, and it never opens more than the bundle described. An application that required access is restored disabled with an access-gate recovery dependency until an enabled provider and access gate are configured again on this deployment, or until an administrator explicitly waives the dependency with a reason (see [restored applications in recovery](deployment.md#restored-applications-in-recovery)).

Application settings include `enabled`, `provider_id`, `public_origin`, `allowed_groups`, `allow_any_authenticated`, `session_minutes`, `exceptions`, `identity_headers`, `identity_token` and `revision`. An enabled restriction must explicitly select groups or allow all authenticated identities. `public_origin` must be HTTPS and match an application hostname. Group values are exact OIDC claim values or LDAP distinguished names. Custom OIDC group claims can use `roles` for Entra application roles. Google login does not supply Workspace group membership; use a group-capable broker or explicitly allow authenticated identities from a configured provider.

`identity_headers` is off by default and has this shape:

```json
{
  "enabled": true,
  "subject": {"enabled": true, "header": "X-Aegis-Identity-Subject"},
  "username": {"enabled": true, "header": "Remote-User"},
  "email": {"enabled": false, "header": "X-Aegis-Identity-Email"},
  "groups": {"enabled": true, "header": "X-Aegis-Identity-Groups"}
}
```

The fixed names are `X-Aegis-Identity-Subject`, `X-Aegis-Identity-User`, `X-Aegis-Identity-Email` and `X-Aegis-Identity-Groups`; each field can name one custom header instead. Header names are case-insensitive and limited to 128 bytes. `Host`, `Cookie`, `Authorization`, `Forwarded`, `X-Forwarded-*`, hop-by-hop headers, another gateway-managed name and any header already used by the application's header settings are rejected. Forwarding requires sign-in to be enabled and at least one selected field.

`identity_token` is a separate opt-in block and is off by default:

```json
{"enabled": true, "header": "X-Aegis-Identity-Token", "ttl_seconds": 60}
```

The header defaults to `X-Aegis-Identity-Token` and follows the same header-name rules as a field above, including collision checks with identity field names and the application's header settings. `ttl_seconds` accepts 15–300 seconds (default 60). Enabling it requires sign-in, and it can be used alone or alongside the plain identity headers. An access settings update that omits the `identity_token` block keeps the stored block; send `enabled: false` explicitly to turn it off. A token is issued only to an allowed signed-in visitor's upstream request and WebSocket opening request; a request over the token limit is refused with 403. Incoming identity token headers are stripped in every spelling, repeated form, underscore variant and trailer, exactly like the plain identity headers.

## Verifying a signed identity token

When `identity_token` is enabled, Aegis adds one compact JWT in the configured header. The token is signed with ES256 (ECDSA P-256) and is bound to the application's configured `public_origin`:

- `iss` and `aud` are both the application's `public_origin`, for example `https://finance.example.com`.
- `sub` is the signed-in subject (the OIDC subject or LDAP distinguished name).
- `preferred_username` is the user name, and `email` is the email address when present.
- `groups` is the array of group or role values from the sign-in session, possibly empty.
- `iat` and `exp` are the issue and expiry times as NumericDate seconds; `exp - iat` equals `ttl_seconds`.
- The protected JWS header carries `alg: ES256`, `typ: JWT` and the signing key identifier `kid`.

The public key set is published without sign-in at `https://<public_origin>/__aegis/auth/jwks` (GET or HEAD, JSON Web Key Set, five-minute cache lifetime). Signing keys use an explicit 24-hour lifetime; a newly created key takes over signing and the retired key stays in the key set for at least two hours before removal, so tokens issued before a rotation remain verifiable during the overlap. Fetch the key set over HTTPS, select the key whose `kid` matches the token header, and refetch on an unknown `kid`.

To verify a token, an application should:

1. Read the compact JWT from the configured header and reject an empty or oversized value.
2. Parse it allowing only `ES256`, find the matching `kid` in the cached key set, and verify the signature; reject unknown algorithms and unknown key identifiers.
3. Require `iss` and `aud` to equal the application's exact `public_origin`, and reject a token issued for another application.
4. Require `exp` to be in the future with at most a small clock-skew allowance (30–60 seconds is enough), and reject an `iat` in the future.
5. Map `sub`, `preferred_username`, `email` and `groups` into the application's account or authorization model. Treat `groups` as an untrusted list supplied by the identity provider until the application's own authorization rules accept it.

The token is a bearer credential until it expires: send it only over HTTPS, do not log it, and keep the application reachable only through Aegis where plain identity headers are also enabled. A signature proves the identity came from Aegis; it does not create an application-local session, so the application still enforces its own authorization. Verification limits: `sub`, `preferred_username` and `email` are each limited to 8 KiB, `groups` to 100 entries and 8 KiB of JSON, and the serialized token header value to 16 KiB; over a limit Aegis refuses the request instead of issuing a shortened token. Tokens are regenerated per request, so the actual expiry is `ttl_seconds` from that upstream request, and a client cannot refresh or replay a token after the configured expiry.

## Enforcement and operations

Sessions are host- and application-bound, stored as token hashes in PostgreSQL, and validated against current provider/access revisions on each protected request. Cookies are Secure, HttpOnly, SameSite=Lax and host-only. Database failure denies protected requests. Provider failure never grants access. Group membership is evaluated at sign-in and remains valid only for the configured session lifetime (also capped by OIDC token expiry); revoke sessions to require earlier reevaluation. Revocation applies to new requests; already authorized requests and open WebSocket/streaming connections may finish. No user password is stored.

OIDC callback URLs are the configured application origin plus `/__aegis/auth/callback`. LDAP login and logout use the same reserved `/__aegis/auth/` namespace. Only a top-level page navigation redirects to sign-in: requests for an image, script, style, media, font, frame content or data receive `401` without starting a sign-in or using sign-in attempts. The decision reads `Sec-Fetch-Mode` and `Sec-Fetch-Dest` first and falls back to `Accept` for clients that omit them; requests that are not clear keep the previous behaviour. Each browser tab has its own state-bound flow cookie, so several tabs can sign in at the same time without invalidating each other. Login routes have bounded bodies, concurrency and attempt limits and bypass traffic-body capture. The password, callback and per-client attempt limits stay unchanged. When a visitor reaches a limit, Aegis answers `429` with `Retry-After`, shows the wait time and offers a **Try again** button. Application session cookies are removed before forwarding.

Incoming identity headers and identity token headers are removed from every request before inspection and forwarding, on every path and for signed-out visitors: all configured names, every `X-Aegis-Identity-*` name, mixed-case and repeated spellings, `_` in place of `-`, trailer declarations and trailer values. Only after that strip does Aegis set the selected headers on a signed-in visitor's upstream request. A field with no value is omitted. Values are encoded as ASCII: `%` and every byte outside U+0020–U+007E are percent-encoded from UTF-8 (`%XX`, uppercase), and a comma inside a group name is encoded as `%2C`; groups are comma-separated. Each value is limited to 8 KiB, and at most 100 groups (8 KiB combined) are forwarded. Over a limit, Aegis refuses the request with 403 instead of sending a shortened group list. WebSocket upgrade requests carry the same headers. Authentication does not automatically log a user into an upstream application's own account system, and an application must be reachable only through Aegis: anyone who can reach it directly can send these headers themselves. The optional `identity_token` adds a signed JWT described below.

Only expose upstream applications through Aegis. TLS verification is mandatory for providers; an internal CA can be supplied. LDAP accepts `ldaps://` or mandatory StartTLS on `ldap://`. Private directory and identity-provider hosts are supported through explicitly configured destinations; discovery endpoints cannot silently send client secrets to a different origin.

## Open paths without sign-in

Unlike a whole application, some endpoints such as webhooks, health checks or public share links must be callable without a browser login. An application's `exceptions` list opens selected paths for selected methods. The list is empty by default, and existing applications behave exactly as before after an upgrade.

Each exception has `match` (`exact` or `prefix`), `path`, `methods` (1–16 uppercase HTTP methods) and an optional `sources` address selection (`object_ids` and `group_ids`, at most 128 entries; empty means any client address). A prefix ends at a path separator: `/public` opens `/public` and `/public/...` but never `/publicity`. The root path `/` is refused as an exception because it would turn the login off; disable the access requirement instead. Reserved `/__aegis` paths cannot be exceptions.

An exception skips only the login. WAF inspection, rate limits, bot checks, network policy and all rules stay on, and incoming `X-Aegis-Identity-*` headers and Aegis session cookies are still removed before forwarding. A normal request that used an exception carries the `application_access_exception` signal on its access row. A WebSocket request on a protected path still needs the login.

An exception matches only a request whose path is already the literal path the application receives: case is preserved and the path is compared as sent. Any spelling a path normalizer would rewrite keeps the login instead of opening an exception, as do percent-encoded paths, path parameters (`;x=y`), trailing dot segments, backslashes, control characters, and requests carrying a path or method override header such as `X-HTTP-Method-Override` or `X-Original-URL`. That includes dot segments (`/public/./page`, `/x/../public/page`) and duplicate slashes (`//public/page`), because the application receives the literal spelling. Prefixes are compared against the whole path.

The dashboard shows a warning listing every enabled application's open paths and refuses `/` in the editor. An agent key needs the Enforce scope and a fresh `simulate_rule_impact` receipt for the exact input to add or change an exception; a tighten-only key cannot add one. Simulation uses the same path, method and source-address matcher as the live gate. Configuration bundles from version 3 carry an application's exceptions; a restore applies them only when the source required access and the target already has an enabled gate, and an application is never restored more open than its bundle described.

## Callback restrictions

The callback allowlist is derived from the saved application assignment: its exact HTTPS `public_origin`, fixed `/__aegis/auth/callback` path, and assigned enabled OIDC provider. LDAP and applications without enabled access have no OIDC callback. Provider selection never comes from callback parameters. A callback on HTTP, another hostname/port, or an encoded variation of the path is rejected instead of redirected. Unknown authentication paths return 404 and never reach the upstream.

Callbacks come through the visitor's browser, not an identity-provider server connection. Provider IP, Origin or Referer allowlists cannot authenticate that browser redirect. Aegis instead verifies the browser cookie and expiring, one-time state bound to the application, provider and both configuration revisions, followed by PKCE, nonce and signed ID-token validation. Malformed, duplicated, oversized or conflicting callback parameters are rejected before provider network work; only GET callbacks without request bodies are supported. Normal provider extension parameters are bounded and ignored.

If a callback includes `iss`, it must exactly match the assigned issuer. If discovery advertised `authorization_response_iss_parameter_supported`, that requirement is saved with the initiating login flow and a callback missing `iss` is rejected before token exchange. Providers without that feature retain the same provider/state/token binding. See [OAuth authorization-server issuer identification (RFC 9207)](https://www.rfc-editor.org/rfc/rfc9207.html). Do not add a broad WAF bypass for these paths: their dedicated handlers validate authentication and exclude credentials from traffic capture.

## Setup from the dashboard

1. Open **Application access** and choose **Add identity provider**. Select a template, enter the issuer/client registration or directory bind settings, and save. A connection test runs automatically; its result distinguishes CA trust, hostname, network and service-bind failures.
2. Choose **Configure access** for an application. Select the provider and canonical HTTPS origin. For OIDC, copy the displayed redirect URI to the provider's web application registration. Configure the ID token to carry the selected group or role claim. For LDAP, browse groups or enter complete DNs.
3. Select the allowed groups/roles and session lifetime, then enable **Require sign-in**. The application must already be reachable over HTTPS. Test with both a permitted user and an unassigned user. The connection diagnostic alone does not prove group authorization.
4. Review **Active sessions**. Revoke one session or all application sessions when access needs to be reevaluated. Disabling a provider denies access to applications that still require it; turn off the application's requirement explicitly to make it public.

For LDAP, the default membership search covers direct groups. Nested membership is directory-specific and must be configured deliberately in `group_filter` (for example an appropriate Active Directory matching-rule filter). OIDC requests only configured scopes; some providers require adding `groups` to scopes before issuing that claim. Entra app-role values are easier to assign and evaluate than large group lists. Provider sessions and MFA policies remain managed by the identity provider.

## Forwarding identity headers to an application

Enable **Forward identity to the application** in the application's access settings, choose the fields and optional header names, and make the application reachable only through Aegis. The application must trust only Aegis for these headers; a direct connection or another proxy path lets a client spoof them. If an application login also exists, disable or restrict it so the forwarded identity is used.

Grafana (`[auth.proxy]` with local accounts disabled or auto sign-up as appropriate; check your Grafana version's option names) uses `username` in `X-WEBAUTH-USER`, `email` in `X-WEBAUTH-EMAIL` and `groups` in `X-WEBAUTH-ROLE` (map the role/email headers in `headers`). Set the Aegis access settings to:

```json
{"identity_headers": {"enabled": true, "subject": {"enabled": false}, "username": {"enabled": true, "header": "X-WEBAUTH-USER"}, "email": {"enabled": true, "header": "X-WEBAUTH-EMAIL"}, "groups": {"enabled": true, "header": "X-WEBAUTH-ROLE"}}}
```

Jenkins with the Reverse Proxy Auth plugin, where the plugin's header names are changed from their defaults to names that avoid the managed `X-Forwarded-*` namespace, can use:

```json
{"identity_headers": {"enabled": true, "subject": {"enabled": false}, "username": {"enabled": true, "header": "X-Remote-User"}, "email": {"enabled": true, "header": "X-Remote-Email"}, "groups": {"enabled": true, "header": "X-Remote-Groups"}}}
```

Both examples are checked as settings by `TestDocumentedIdentityHeaderExamples`; they do not start or contact the named applications. Group names are comma-separated in the header, with commas inside a group percent-encoded; configure the application's group or role mapping to decode the same convention. Forwarded header values are personal data: they are generated per request and never written to access logs, request samples or configuration exports (see [evidence privacy](evidence-privacy.md)).

## Agent setup without dashboard interaction

Use Read, Configuration and Enforce permissions on an existing source-restricted MCP key. Discover presets and current application settings, create the provider with approved credentials, run its test, then discover LDAP group DNs or obtain exact OIDC role/claim values. The complete input shapes are in `get_management_contract` and [the API reference](management-api/19-application-access.md#application-access-oidc-and-ldap).

For application 123, provider 7, and an existing `finance.example.com` host, a simulation call can use:

```json
{
  "method": "PUT",
  "path": "/api/application-access/123",
  "input": {"revision":0,"enabled":true,"provider_id":7,"public_origin":"https://finance.example.com","allowed_groups":["Finance.Reader"],"allow_any_authenticated":false,"session_minutes":30},
  "test_payloads": [
    {"host":"finance.example.com","path":"/","expected":"block"},
    {"host":"finance.example.com","path":"/","identity":{"subject":"test-outsider","groups":["Other.Role"]},"expected":"block"},
    {"host":"finance.example.com","path":"/","identity":{"subject":"test-reader","groups":["Finance.Reader"]},"expected":"allow"}
  ]
}
```

Submit the identical method/path/input with the returned `simulation_id` through `management_operation`, then read back the assignment and wait for every replica to load the new configuration (normally within two seconds). Initial enablement becomes effective as those snapshots refresh. Simulation makes no provider or upstream requests; use a real sign-in to confirm the provider registration and emitted claims. Application authentication cannot mint administrator sessions or MCP keys.

## Upgrade behavior

Update every serving replica before enabling application access; older binaries do not enforce it. Existing applications remain public. The schema upgrade adds provider, access, session and temporary-flow tables; schema 27 also pins issuer-response requirements to each flow. Exceptions are stored in the application access settings JSON, so existing rows need no data migration. This release increments the sealed snapshot format because older snapshots cannot represent a login requirement: the first startup on the new version needs PostgreSQL to build a fresh snapshot. Later database outages continue serving public applications from valid snapshots while protected applications deny access. Avoid rolling back to a binary that predates application authentication while any application requires it; older binaries also ignore `exceptions`, so rolling back would restore the login requirement on those paths.
