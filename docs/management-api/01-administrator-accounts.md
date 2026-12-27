## Administrator accounts

Account routes are self-service for every authenticated administrator; the three roles — owner, operator, read-only — are enforced by the gateway on every request before any handler runs.
Read-only is denied every mutation, operators additionally cannot manage administrators or agent keys, and owners hold account and credential authority.
Sign-in responses include `role`; `GET /me` also reports `mfa_enabled`.

- `POST /login` (`username`, `password`): for an MFA-enrolled administrator, returns `{mfa_required:true, ticket}` without a session cookie.
  `POST /login/mfa` (`ticket`, `code`) completes sign-in with a current six-digit TOTP code or an unused recovery code; the ticket is single-use, expires in five minutes and allows at most five attempts.
  TOTP follows RFC 6238 (SHA-1, six digits, 30-second step, ±1 step of skew) with replay rejection; both endpoints share the sign-in throttling.
- `POST /mfa/enroll` with `{}`: returns `{secret, uri}` exactly once (base32 key and `otpauth://` URI; the dashboard renders the QR locally).
  `POST /mfa/confirm` (`code`) activates MFA and returns ten single-use `recovery_codes` once — stored as bcrypt hashes, never shown again — and revokes every session.
  The confirmation code is burned with its step, so it cannot also complete the first sign-in.
  `POST /mfa/disable` (`password`, `code`) requires the current password plus a fresh TOTP code or an unused recovery code, then revokes every session.
- `POST /password` (`current_password`, `new_password` of 14–72 bytes): rotates the password and revokes every session.
- `GET /sessions`: the caller's active sessions with `id, ip, user_agent, created_at, last_seen_at, current`.
  `DELETE /sessions/{id}` revokes one; `DELETE /sessions` revokes all.
  Sessions live in PostgreSQL, so a revocation applies on the next request from any replica.
- `GET /administrators`, `POST /administrators` (`username`, `password`, `role`, optional `application_scope`), `PUT /administrators/{id}/role` (`role`), `PUT /administrators/{id}/scope` (`application_scope`): owner-only account management.
  An administrator cannot change their own role or application scope, and the workspace always keeps at least one owner.
- `application_scope` is either `"all"` — the default when omitted, and the scope every pre-existing administrator keeps — or an array of 1–100 existing application ids, stored deduplicated.
  The listing and both write responses echo the effective scope.
- A scoped administrator is enforced by the gateway on every request before any handler runs, fail closed.
  They may operate only on their applications: site, per-site settings, application access, custom rules, policies, rule feeds and log reads filtered by an in-scope `site_id`.
  Workspace-wide authorities (administrators, agent keys, certificates, alerting, AI provider, log settings, and the like), unfiltered collection reads such as `GET /rules` or `GET /access-logs` without `site_id`, and objects whose application cannot be resolved are denied with 403.
  Self-service (password, MFA, sessions, `GET /me`, `GET /status`) is unaffected.
  The scope binds existing sessions immediately because it is loaded with each request.
- `POST /reset-password` (`token`, `new_password`): redeems a single-use, expiring token minted host-side by `aegis-waf reset-admin-password`.
  Redemption rotates the password, clears MFA enrollment and revokes every session.
  There is no unauthenticated token creation and no email flow.
- Administrator single sign-on (OIDC): `GET /login/sso` reports `{enabled}` so a login page can offer it.
  `GET /login/sso/redirect` starts a browser sign-in at the configured identity provider — one flow row, browser-bound, PKCE and nonce, ten minutes; `GET /login/sso/callback` redeems exactly that flow, exchanges the code, verifies the ID token (issuer, audience, nonce, signature) and mints the same session a local sign-in would, then redirects to the dashboard.
  Multi-factor authentication is the provider's to enforce; the management plane asks only for `openid`.
  `GET/PUT /administrators/sso` (owner-only) configures the single provider: `issuer` (HTTPS), `client_id`, optional-on-update `client_secret` (sealed at rest, never returned by reads), `role_claim` (default `aegis_role`) and optional `ca_pem`.
  The ID token's role claim — a string or a one-element list — must be exactly `owner`, `operator` or `read_only`; anything else is refused with 403 and audited.
  A first successful sign-in provisions the administrator account (named from `preferred_username`, then email, then the subject; a username collision is suffixed, never linked to the unrelated local account) with no local password, so local sign-in treats it exactly like an unknown username and `POST /password`/`POST /mfa/disable` refuse it.
  The role follows the claim at every sign-in — the provider is authoritative — but a sign-in that would demote the workspace's last owner is refused with 409; adjust roles from a local owner first.
  Local password sign-in always remains available and is never disabled by SSO configuration; the host-side reset token remains the recovery path for any account, SSO-provisioned included.
  Application sign-in sessions (the `__Host-aegis_application` cookie) are a different plane and can never satisfy administrator authentication.
  These routes are dashboard/API-only; the configuration and sign-in endpoints are not part of the MCP operation catalog.

Every state change here is audited transactionally: `administrator.created` (recording role and scope), `administrator.role_changed`, `administrator.scope_changed` (recording the old and new scope), `administrator.mfa_enrolled`, `administrator.mfa_disabled`, `administrator.password_changed`, `administrator.password_reset`, `administrator.reset_token_created`, `administrator.sso_configured` and `session.revoked`; SSO provisioning records `administrator.created` with `via=sso`, and refused provider sign-ins audit `login.failed`.
Stored TOTP secrets are AES-256-GCM sealed with an administrator-bound AAD and are never returned by reads.
These routes are dashboard/API-only and are not part of the MCP operation catalog; agent keys keep their own scope enforcement unchanged.

