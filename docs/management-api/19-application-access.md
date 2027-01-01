## Application access: OIDC and LDAP

These providers authenticate visitors to proxied applications.
They do not change administrator or MCP authentication.
Every setup step is available through `management_read` for reads and `management_operation` for changes using the paths below; no dashboard-only state is required.
Provider reads are `{id,revision,settings,has_secret}`; inventory also includes `applications`.
Send **flat settings fields**, not the read wrapper, on writes.
Secrets are write-only and encrypted.
Empty/omitted `secret` preserves the saved secret; `clear_secret:true` removes an OIDC secret.
Changing issuer/client ID, directory URL/bind DN or CA requires resupplying an existing secret.
LDAP requires a nonempty service password.

| Operation                                                 | MCP scope            | Input / result                                                                                                                                                           |
| --------------------------------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /identity-providers`, `GET /identity-providers/{id}` | Read                 | Redacted settings and revision                                                                                                                                           |
| `GET /identity-providers/presets`                         | Read                 | Templates for custom OIDC, Authentik, Entra ID, Google, OpenLDAP and Active Directory                                                                                    |
| `POST /identity-providers`                                | Configuration        | Provider fields below; returns `{id}`                                                                                                                                    |
| `PUT /identity-providers/{id}`                            | Enforce              | Complete provider fields and current `revision`; invalidates sessions                                                                                                    |
| `DELETE /identity-providers/{id}`                         | Enforce              | Remove an unassigned provider; assigned providers return 409                                                                                                             |
| `POST /identity-providers/{id}/test`                      | Configuration        | `{}`; returns `{ok,stage,message}` for discovery/TLS or directory service bind; does not establish that interactive login or group claims work                           |
| `POST /identity-providers/{id}/groups`                    | Configuration        | `{search:"finance"}`; LDAP returns `{supported:true,groups:[{id:<DN>,name}],truncated}` (at most 100); OIDC returns `supported:false` with instructions for token claims |
| `GET /application-access`, `GET /application-access/{id}` | Read                 | `{site_id,revision,settings}`; inventory includes application name and hostnames                                                                                         |
| `PUT /application-access/{id}`                            | Enforce + simulation | Complete access settings below and current revision; absent settings start at revision 0                                                                                 |
| `GET /application-sessions?site_id=123`                   | Read                 | Newest 200 active sessions: `id,site_id,provider_id,identity,created_at,expires_at`; no usable session token                                                             |
| `DELETE /application-sessions/{id}`                       | Enforce              | Revoke an opaque session ID                                                                                                                                              |
| `POST /application-access/{id}/revoke`                    | Enforce              | `{}`; revoke all sessions for an application                                                                                                                             |

OIDC creation example (use the actual tenant issuer, client ID and approved secret):

```json
{
  "name": "Company Entra",
  "type": "oidc",
  "enabled": true,
  "secret": "<client secret>",
  "oidc": {
    "issuer": "https://login.microsoftonline.com/<tenant-id>/v2.0",
    "client_id": "<client-id>",
    "scopes": ["openid", "profile", "email"],
    "groups_claim": "roles"
  }
}
```

LDAP creation example:

```json
{
  "name": "Company directory",
  "type": "ldap",
  "enabled": true,
  "secret": "<service bind password>",
  "ca_pem": "<optional PEM CA>",
  "ldap": {
    "url": "ldaps://directory.example.com:636",
    "bind_dn": "cn=aegis,ou=service,dc=example,dc=com",
    "user_base_dn": "ou=people,dc=example,dc=com",
    "user_filter": "(uid={username})",
    "username_attribute": "uid",
    "email_attribute": "mail",
    "groups_attribute": "memberOf",
    "group_base_dn": "ou=groups,dc=example,dc=com",
    "group_filter": "(member={dn})",
    "group_name_attribute": "cn"
  }
}
```

Use the Active Directory preset for `sAMAccountName` and its disabled-account filter.
`ldap://` requires StartTLS; cleartext binds and certificate-verification bypass are unavailable.
User input is filter-escaped.
User search must resolve exactly one DN; an empty user password is rejected before binding.
A configured group base searches additional membership using `{dn}` and/or `{username}`; without it, membership comes from the user group attribute.
Nested groups are not expanded automatically.
Only explicitly configured group searches can add them.

Application settings include `enabled`, `provider_id`, `public_origin`, `allowed_groups`, `allow_any_authenticated`, `session_minutes`, `identity_headers` and `identity_token`.
`identity_headers` is the optional identity-forwarding block, off by default:

```json
{
  "enabled": false,
  "subject": {"enabled": false, "header": "X-Aegis-Identity-Subject"},
  "username": {"enabled": false, "header": "X-Aegis-Identity-User"},
  "email": {"enabled": false, "header": "X-Aegis-Identity-Email"},
  "groups": {"enabled": false, "header": "X-Aegis-Identity-Groups"}
}
```

`enabled` requires `enabled:true` on the access assignment (sign-in) and at least one selected field.
The fixed names above are the defaults; each field may set one custom header name instead (case-insensitive, at most 128 bytes).
Custom names cannot be `Host`, `Cookie`, `Authorization`, `Forwarded`, `X-Forwarded-*`, hop-by-hop headers, any other `X-Aegis-Identity-*` name or a header used by the application's `headers` settings.
The collision check covers every configured field name whether or not the field is selected and whether forwarding is on or off; it runs when application access settings are saved, when the application's headers are saved and when a configuration bundle is imported.
Header values are sent only to an allowed signed-in visitor's upstream request and to the WebSocket opening request; a field with no value is omitted.
All configured and `X-Aegis-Identity-*` headers are stripped from every incoming request first, including mixed-case, repeated, `_`-for-`-` spellings, trailers and signed-out visitors.
Values are ASCII: `%` and bytes outside U+0020–U+007E are percent-encoded from UTF-8, a comma inside a group name becomes `%2C`, groups are comma-separated, at most 100 groups and 8 KiB per value are forwarded.
A value or group list over a limit refuses the request with 403 instead of sending fewer groups.
The values are personal data and are not written to access logs, samples or configuration exports ([evidence privacy](../evidence-privacy.md)).
`identity_token` is the optional signed identity token block, off by default:

```json
{
  "enabled": false,
  "header": "X-Aegis-Identity-Token",
  "ttl_seconds": 60
}
```

`identity_token.enabled` requires `enabled:true` on the access assignment and can be enabled alone or with `identity_headers`.
An update that omits the `identity_token` block keeps the stored block; send the block with `enabled:false` to turn it off, and creation without the block gets the off default.
`identity_token.header` defaults to `X-Aegis-Identity-Token`, is case-insensitive, at most 128 bytes, and follows the same forbidden-name and custom `X-Aegis-Identity-*` rules as an identity field name.
`identity_token.header` must also differ from every configured identity field name and from every header used by the application's `headers` settings, whether or not either option is enabled; the collision checks apply on application-access saves, application header saves and configuration bundle imports.
`identity_token.ttl_seconds` accepts 15–300 seconds (default 60).
When enabled, each allowed signed-in visitor's upstream request and WebSocket opening request carries one compact ES256 JWT in the configured header.
The token claims are `iss` and `aud` (both equal the application's `public_origin`), `sub`, optional `preferred_username` and `email`, array `groups`, `iat` and `exp`; the protected JWS header carries `alg: ES256`, `typ: JWT` and `kid`.
The public key set is published without sign-in at `https://<public_origin>/__aegis/auth/jwks` (GET/HEAD, JSON Web Key Set, five-minute cache).
Signing keys rotate on a 24-hour lifetime and retired keys remain published for at least two hours, so tokens from before a rotation stay verifiable during the overlap.
All configured identity token and `X-Aegis-Identity-*` headers are stripped from incoming requests in every spelling, repeated form, underscore variant and trailer.
An application verifies the token by checking the ES256 signature against the matching `kid`, then `iss` and `aud` equal to its exact `public_origin`, and `exp` in the future with a small clock-skew allowance; it also rejects unknown key identifiers and another application's token.
Token claim limits are 8 KiB each for `sub`, `preferred_username` and `email`, 100 `groups` entries and 8 KiB of JSON groups, and 16 KiB for the serialized header value; over a limit the request is refused with 403.
The token header value is personal data and is not written to access logs, samples or configuration exports; the private signing keys are sealed with the deployment encryption key and never returned by management reads.

Access assignment example for application 123 and provider 7:

```json
{
  "revision": 0,
  "enabled": true,
  "provider_id": 7,
  "public_origin": "https://finance.example.com",
  "allowed_groups": ["Finance.Reader"],
  "allow_any_authenticated": false,
  "session_minutes": 30,
  "exceptions": [
    {"match": "prefix", "path": "/webhooks", "methods": ["POST"], "sources": {"object_ids": [], "group_ids": []}},
    {"match": "exact", "path": "/healthz", "methods": ["GET", "HEAD"], "sources": {"object_ids": [12], "group_ids": []}}
  ],
  "identity_headers": {
    "enabled": true,
    "subject": {"enabled": false},
    "username": {"enabled": true, "header": "Remote-User"},
    "email": {"enabled": true, "header": "Remote-Email"},
    "groups": {"enabled": true, "header": "Remote-Groups"}
  },
  "identity_token": {
    "enabled": true,
    "header": "X-Aegis-Identity-Token",
    "ttl_seconds": 60
  }
}
```

`public_origin` must be HTTPS and use an application hostname.
Register `https://finance.example.com/__aegis/auth/callback` as the OIDC redirect URI.
Entra app roles use exact values from `roles`; token `groups` normally uses group object IDs.
LDAP uses full group DNs, compared with LDAP DN case folding.
At most 100 allowed values; matching any one grants access.
Missing OIDC claims, including group-overage tokens without group values, deny restricted access.
Google ID tokens do not include Workspace group membership.
`allow_any_authenticated:true` requires empty `allowed_groups` and explicitly permits every identity accepted by the provider; for Google this can mean any Google account.
Configure tenant/account restrictions at the provider.

`exceptions` is empty by default and accepts at most 32 entries.
`exceptions` are compared with the same path, method and expanded source-address matcher as the live gate, so a simulated open path matches the live decision.
Each entry has `match` (`exact` or `prefix`), a canonical `path`, 1–16 distinct uppercase `methods`, and optional `sources` (`object_ids`, `group_ids`, at most 128 references total; empty means any client address).
The root path `/` and reserved `/__aegis` paths are refused; a prefix ends at a path separator, so `/public` never opens `/publicity`.
Exceptions skip only the login; inspection, rate limits, bot checks, network policy and rules stay on, `X-Aegis-Identity-*` headers and session cookies are still stripped, and an allowed request logs the `application_access_exception` signal.
The comparison uses the literal path the application receives, with case preserved. Any spelling a path normalizer would rewrite (dot segments, duplicate slashes), percent-encoded paths, path parameters (`;x=y`), trailing dot segments, backslashes, control characters and path/method override headers such as `X-HTTP-Method-Override` or `X-Original-URL` keep the login.
A WebSocket on a protected path still needs the login.
Exceptions are stored in the access settings JSON; no schema change is needed.
Version 3 configuration bundles carry `access_exceptions`; a restore applies them only when the source required access and the target already has an enabled gate, never opening more than the bundle described.
An agent key needs the Enforce scope and a fresh `simulate_rule_impact` receipt for the exact input; a tighten-only key cannot add an exception.

Sessions last 5–1440 minutes (default 30), capped by OIDC ID-token expiry.
Membership is checked at sign-in; revoke sessions to force earlier reevaluation.
Provider/access edits invalidate sessions on the next request through revision checks; already authorized requests and open WebSocket/streaming connections may finish.
Protected requests require PostgreSQL even when a sealed snapshot is available; outage denies access.
WAF Off/Observe and network bypass do not bypass login.
Provider failure never grants access.
Login routes bypass traffic-body capture; session cookies and spoofed `X-Aegis-Identity-*` headers are removed before forwarding.
An upstream application's own login remains independent.
Identity forwarding sends the signed-in subject, user name, email and groups; the application must be reachable only through Aegis, otherwise anyone can send those headers.
`identity_token` sends the same identity as a short-lived signed ES256 JWT with the application audience; applications verify it with the published keys at `/__aegis/auth/jwks` on their own origin.
Application logout is `/__aegis/auth/logout` and requires a CSRF-protected form submission.

OIDC uses code flow, PKCE, state, nonce and issuer/audience/signature checks.
Provider URLs must use HTTPS.
Discovery endpoints must share the issuer origin, except Google's documented token/key origins; redirects are not followed.
Custom CA roots and explicitly configured private hosts are supported.
Limits: 20 providers, 8 concurrent provider operations per replica, 1 MiB OIDC responses, 2 MiB directory read budget, 1024 pending OIDC flows and 10000 active sessions.
Authentication attempts have shared database rate limits.
Only a top-level page navigation redirects to sign-in; image, script, style, media, font, frame and data requests receive `401` without starting a sign-in or consuming that limit.
`Sec-Fetch-Mode` and `Sec-Fetch-Dest` decide first, with `Accept` as the fallback for clients that omit them; unclear requests keep the previous behaviour.
Each sign-in flow binds its own browser cookie, so concurrent browser tabs all complete sign-in.
A limited visitor receives `429` with `Retry-After`, the wait time and a **Try again** button.
The peer, password and callback limits are unchanged and forged request headers do not raise them or grant access.

Before `PUT /application-access/{id}` through MCP, run `simulate_rule_impact` for the exact input.
Synthetic requests accept optional `identity:{subject,username?,email?,groups:[...]}`.
Omit identity to test anonymous access; use an unrelated group for denial and a permitted group for acceptance.
Claims are synthetic test data, never a way to authenticate a live request.
Historical traffic has no retained identity claims and produces unknown for protected applications.
Simulation tests group authorization, open-path exceptions and the configured WAF rules; it does not contact the identity provider or verify credentials.
Provider edits/tests and session revocation do not require a simulation receipt.
See the [application access guide](../application-access.md).

Callback permissions follow the saved application assignment automatically: only its exact HTTPS origin and fixed `/__aegis/auth/callback` path accept an OIDC response for its assigned enabled provider.
There is no wildcard callback or independent source-IP bypass to configure.
Callback state is browser/application/provider/revision-bound; malformed, duplicated and conflicting parameters are rejected.
The `iss` parameter, when supplied, must match the configured issuer and is mandatory if the provider advertised issuer-response support when login began.
LDAP has no OIDC callback.
These protections apply equally to UI, API and MCP-created assignments.

