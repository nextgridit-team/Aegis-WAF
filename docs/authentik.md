# Put applications behind an Authentik login

This guide puts an application behind an Authentik sign-in with Aegis in front of it. It covers the two common setups and what to do when a step fails. The provider, redirect address, client secret, group, sign-out and verification steps below were checked against the official Authentik 2026.11.1 image, not only against a test provider; the automated check at the end of this page exercises them for both setups.

The examples use `https://auth.example.com` for Authentik, `https://app.example.com` for an application that has its own OpenID Connect login, and `https://app2.example.com` for an application that has no login of its own. Substitute your own hostnames.

## Which setup do I need?

- **Setup 1: the application has its own OpenID Connect (OIDC) login.** Aegis asks Authentik for the login, and the application also uses Authentik. Because the browser keeps its Authentik session, the visitor enters the password once and both logins complete. Continue with [Setup 1](#setup-1-an-application-with-its-own-oidc-login).
- **Setup 2: the application has no login, or only accepts one through a proxy.** The request path is visitor, Aegis with its Authentik login, an Authentik proxy outpost, then the application. Continue with [Setup 2: an application with no login or a proxy-only login](#setup-2-an-application-with-no-login-or-a-proxy-only-login).

Setup 2 is not always needed. Aegis can pass the signed-in subject, user name, email and groups to the application as headers, or send a short-lived signed token the application verifies. If the application accepts standard reverse-proxy identity headers (for example Grafana, Jenkins or an auth-proxy login) or can verify a JWT, use those options from [application access](application-access.md#forwarding-identity-headers-to-an-application) instead of adding an outpost. Use the Authentik proxy outpost when the application specifically expects Authentik outpost headers (`X-authentik-username`, `X-authentik-groups` and the other outpost headers) or another outpost feature.

## Before you start

1. Aegis and Authentik must be reachable over HTTPS. The application's public origin must be HTTPS and must match one of the application's hostnames in Aegis.
2. Aegis verifies Authentik's TLS certificate. Use a certificate Authentik's hostname is valid for and that Aegis trusts. If Authentik uses an internal certificate authority, paste that CA's PEM certificate into the Aegis identity provider's **CA certificate** field.
3. The application must already be routed through Aegis: create the site with its hostname and upstream before adding the login requirement.
4. Have an Authentik administrator account and an Aegis administrator account.
5. In Authentik, create the group that may sign in (for example `aegis-users`) under **Directory → Groups**, and add the users under **Directory → Users**. Group names are matched exactly and case-sensitively. A missing group claim is the most common cause of a refused sign-in; see [Troubleshooting](#when-something-goes-wrong).

## Setup 1: an application with its own OIDC login

### Step 1: Create the Authentik application and provider for Aegis

1. In Authentik open **Applications → Applications** and click **New Application → with New Provider…**.
2. Under **Application Details** enter a name (for example `Aegis app one`) and a slug (for example `aegis-app1`). The slug becomes part of the issuer URL.
3. On **Choose a Provider Type** select **OAuth2/OpenID Connect**.
4. On **Configure OAuth2 Provider** set:
   - **Name**: `Aegis app one`.
   - **Authorization flow**: the implicit-consent authorization flow, `default-provider-authorization-implicit-consent` (named **Authorize Application**; its title is **Redirecting to %(app)s**). It returns an already signed-in visitor to the application without an extra consent page.
   - **Client type**: **Confidential**.
   - **Client ID** and **Client Secret**: keep the generated values and copy both.
   - **Redirect URIs**: click **Add entry**, choose matching mode **Strict**, redirect URI type **Authorization**, and enter `https://app.example.com/__aegis/auth/callback` exactly. No trailing slash, no query string, lowercase hostname.
   - **Signing Keypair**: keep the selected default keypair.
   - **Scopes**: select **openid**, **email** and **profile**. Authentik's default `profile` scope mapping supplies the `groups` claim as the list of the user's Authentik group names. Leave **Include claims in id_token** enabled under **Advanced protocol settings**, otherwise Aegis cannot read the user's groups from the identity token.
5. Click **Create Application**. Open the provider and copy the **OpenID Configuration Issuer** URL, for example `https://auth.example.com/application/o/aegis-app1/`. Keep the trailing slash; it must match the issuer exactly.

If your organization needs a claim with another name (for example `roles`), create a scope mapping under **Customization → Property Mappings → Create → Scope Mapping** with the desired scope name and an expression returning that claim as a list of strings, add the mapping to the provider's **Scopes**, and use the same claim name in Aegis's **Groups claim** field.

### Step 2: Add the provider and the login requirement in Aegis

1. In Aegis open **Application access** and click **Add identity provider**. Choose the **Authentik** template and set:
   - **Name**: `Authentik app one`.
   - **Type**: **OIDC** and **Enabled** on.
   - **Issuer**: `https://auth.example.com/application/o/aegis-app1/`.
   - **Client ID** and **Client secret**: the values copied from Authentik.
   - **Scopes**: `openid profile email`.
   - **Groups claim**: `groups` (or your custom claim name).
   - **CA certificate**: paste your CA's PEM certificate only when Authentik's certificate is not publicly trusted.
2. Save the provider. Aegis runs its connection test and should show **Discovery, TLS and endpoint origins verified. Register each application's callback URL, then test a real sign-in.** That test checks discovery, TLS and endpoint origins; it does not prove interactive login or group claims.
3. Choose **Configure access** for the application and set:
   - **Identity provider**: `Authentik app one`.
   - **Public origin**: `https://app.example.com`. This must be the HTTPS origin of one of the application's hostnames in Aegis.
   - **Allowed groups**: `aegis-users` (the exact Authentik group name).
   - **Allow any authenticated user**: off.
   - **Session minutes**: for example `30`.
   - **Require sign-in**: on.
4. Save. The dialog shows the application's redirect URI; it must equal `https://app.example.com/__aegis/auth/callback`, the entry created in Authentik in step 1.

### Step 3: Connect the application's own login

The application keeps its own OIDC configuration and its own client registration in Authentik:

1. In Authentik create a second **OAuth2/OpenID Connect** provider and application for the application itself (for example slug `app1-portal`). Use the redirect URI and settings from the application's own documentation, a separate client ID and secret, and the same `openid`, `email` and `profile` scopes. This is separate from the `aegis-app1` client Aegis uses.
2. Configure the application's OIDC login with the issuer `https://auth.example.com/application/o/app1-portal/`, its own client ID and secret, and its own callback URL, for example `https://app.example.com/app/callback`.
3. Access the application through `https://app.example.com`. Aegis redirects the browser to Authentik; after the visitor signs in, Authentik sets its session cookie for `auth.example.com`. When the application starts its own OIDC login, Authentik sees that session and returns to the application without asking for the password again. The visitor signs in once.

Aegis does not forward identity headers to this application unless you enable **Forward identity to the application**; the application trusts its own OIDC login.

### Step 4: Check that it works

Use a private browser window so old cookies do not hide a problem.

1. Open `https://app.example.com`. Without a login you should be redirected to the Authentik sign-in page and see the application only after signing in.
2. Sign in as a user in `aegis-users`. Aegis redirects back to the application, and the application's own login completes without a second password prompt.
3. Open a private window and sign in as a user who is not in `aegis-users`. Authentik authenticates the user, then Aegis refuses the request with the page **identity does not belong to an allowed group**. The application is never reached.
4. Sign out at `https://app.example.com/__aegis/auth/logout` (the sign-out page has a **Sign out** button). Requests with the old session are sent to the sign-in page again.

### Sign-out in setup 1

- Aegis sign-out is at `https://app.example.com/__aegis/auth/logout`. It deletes the application session in PostgreSQL and clears the Aegis cookie, so the old cookie stops working immediately. You can link this address from the application or give it to visitors.
- Aegis does **not** call the provider's logout endpoint and does **not** end the visitor's Authentik session. Because Authentik still has its session cookie, the next visit may sign back in without a password until the visitor signs out of Authentik too. To end the identity-provider session, sign out from Authentik's user menu (or run Authentik's default invalidation flow at `https://auth.example.com/if/flow/default-invalidation-flow/`).
- The application's own session is separate. Sign out of the application as well on a shared browser.
- To revoke every Aegis session for the application (for example after removing someone from the group), open **Application access → Active sessions** and revoke one session or all sessions. Aegis re-evaluates group membership at sign-in; revocation applies to new requests, and open WebSocket or streaming connections may finish.

## Setup 2: an application with no login or a proxy-only login

Use this setup only when the application needs the Authentik proxy outpost. The visitor signs in at Authentik once; Aegis enforces the login and group, and the outpost forwards its own identity headers to the application.

```
Visitor -> Aegis (Authentik login + allowed group) -> Authentik proxy outpost -> application
```

### Step 1: Create the Authentik application and provider for Aegis

Repeat step 1 of [Setup 1](#step-1-create-the-authentik-application-and-provider-for-aegis) for `https://app2.example.com`: create an OAuth2/OpenID Connect application and provider (for example slug `aegis-app2`) with the strict redirect URI `https://app2.example.com/__aegis/auth/callback`. This is the login Aegis itself enforces.

### Step 2: Create the proxy application and provider

1. In Authentik open **Applications → Applications** and click **New Application → with New Provider…**.
2. Under **Application Details** enter a name (for example `App Two`) and a slug (for example `app2`).
3. On **Choose a Provider Type** select **Proxy Provider**.
4. On **Configure Proxy Provider** set:
   - **Name**: `App Two proxy`.
   - **Authorization flow**: `default-provider-authorization-implicit-consent` (**Authorize Application**).
   - **External host**: `https://app2.example.com`. It must exactly match the Aegis public origin and include the scheme; do not enter an internal service name or the outpost's address here.
   - **Internal host**: the application's address as reachable from the outpost, for example `http://app2:8080`. Leave **Internal host SSL Validation** on when that address is HTTPS.
   - **Mode**: **Proxy** (the default).
5. Click **Create Application**.

### Step 3: Assign the application to a proxy outpost

You can use the embedded outpost that runs inside the Authentik server, or a separate proxy outpost container.

- **Embedded outpost:** open **Applications → Outposts**, edit **authentik Embedded Outpost**, add `App Two` under **Applications**, and click **Update**. The embedded outpost listens on the same ports as Authentik (`9000` and `9443`).
- **Separate outpost:** open **Applications → Outposts** and click **New Outpost**. Give it a name (for example `Aegis proxy outpost`), set **Type** to **Proxy**, leave the integration empty for a manually run container, add `App Two` under **Applications**, and click **Create**. On the outpost page click **Copy token**. Start the container with the same version as the Authentik server, for example:
  ```sh
  docker run -d --name authentik-proxy --network your-shared-network \
    -e AUTHENTIK_HOST=https://auth.example.com \
    -e AUTHENTIK_INSECURE=false \
    -e AUTHENTIK_TOKEN=<the copied token> \
    ghcr.io/goauthentik/proxy:2026.11.1
  ```
  If the outpost reaches Authentik over a different internal address, set `AUTHENTIK_HOST_BROWSER=https://auth.example.com` so browser redirects use the public URL. The automated check runs the outpost on the private network with `AUTHENTIK_HOST=http://authentik-server:9000` and `AUTHENTIK_HOST_BROWSER=https://auth.example.com`. If Authentik uses a certificate the outpost cannot verify, use that internal HTTP address on a trusted private network, or set `AUTHENTIK_INSECURE=true` knowingly; preferring a certificate the outpost trusts is safer.

The outpost must be able to reach both Authentik and the application's internal host.

### Step 4: Configure Aegis

1. Add an identity provider in Aegis for `aegis-app2` (issuer `https://auth.example.com/application/o/aegis-app2/`, its client ID and secret, scopes `openid profile email`, groups claim `groups`) and run its connection test, as in Setup 1 step 2.
2. Configure access for the `app2.example.com` application with public origin `https://app2.example.com`, allowed group `aegis-users`, and **Require sign-in** on.
3. On the application's routing/site settings, set the upstream to the proxy outpost's HTTP listener (for example `http://authentik-proxy:9000`, or `http://outpost:9000` in the automated check) and keep **Preserve Host** enabled so the outpost receives the original `Host: app2.example.com`. Aegis still serves HTTPS for `app2.example.com`; the hop from Aegis to the outpost can be plain HTTP on a private network. If the outpost listens on HTTPS, use its HTTPS URL and certificate settings instead.
4. Do not point the application's upstream directly at the application; that would bypass the outpost.

### Step 5: Check that it works

1. In a private window open `https://app2.example.com`. Without a login, Aegis redirects to the Authentik sign-in page. The application receives no request.
2. Sign in as a user in `aegis-users`. Aegis completes its login, forwards the request to the outpost, and the outpost completes its own OIDC flow against Authentik using the same browser session, so no second password prompt appears. The application receives the outpost's `X-authentik-username`, `X-authentik-groups` and related headers.
3. Sign in as a user outside `aegis-users`. Aegis refuses the request with **identity does not belong to an allowed group**, and the application receives nothing.
4. Sign out at `https://app2.example.com/__aegis/auth/logout`. The old Aegis session is refused. As in Setup 1, Aegis does not end the Authentik session or the outpost's own cookie; end the Authentik session from its user menu and revoke Aegis sessions under **Application access → Active sessions** when access must really end. Sign out of the application too if it has its own session.
5. The application must only be reachable through Aegis. A visitor who can reach the application or the outpost directly can send or bypass identity headers.

## When something goes wrong

| What the person sees | Cause | What to do |
| --- | --- | --- |
| Authentik shows **Redirect URI Error** and **The request fails due to a missing, invalid, or mismatching redirection URI (redirect_uri)** | The redirect URI Aegis sends is not registered on the Authentik provider. | In the Authentik provider's **Redirect URIs**, add an entry with matching mode **Strict**, type **Authorization**, and exactly `https://<public-origin>/__aegis/auth/callback` for the application's public origin. Check scheme, hostname, port and trailing slash. The Aegis public origin must use the same exact hostname. If the callback reaches Aegis with a different host or without HTTPS, Aegis answers **callback URL must exactly match the configured HTTPS application origin**. |
| Authentik shows **Redirect URI Error**, or Aegis shows **invalid sign-in callback; start again** / **sign-in request expired or already used; start again** | The callback was opened in another browser or tab, the flow took longer than ten minutes, or the browser dropped the flow cookie. | Start the sign-in again in the same browser window without switching browsers, and keep the same `https://` hostname throughout. Do not reuse a callback URL from history. |
| After signing in at Authentik, Aegis shows **identity token verification failed**, or the provider test says **Provider certificate is expired, not yet valid, or otherwise invalid. Check the certificate and system clock.** | The Aegis host and the Authentik host clocks differ, or the provider certificate is not valid at the current time. | Synchronise both hosts with NTP and wait for the difference to disappear; then sign in again. Identity tokens are short-lived and Aegis rejects a token issued in the future or already expired. Replace an expired certificate. |
| The provider test says **Provider certificate issuer is not trusted. Add the directory or identity provider's CA certificate.**, or signing in shows **application authentication unavailable; retry shortly** (HTTP 503). | Aegis does not trust Authentik's TLS certificate, or the issuer hostname is not covered by the certificate (**Provider certificate does not cover the configured hostname. Use a hostname covered by its certificate.**). | Paste the issuing CA's PEM certificate into the Aegis identity provider's **CA certificate** field, or use a publicly trusted certificate whose subject alternative names include the exact issuer hostname. Keep the issuer URL on HTTPS and matching the certificate hostname. Run the provider test again before testing a sign-in. |
| After signing in, Aegis shows **identity does not belong to an allowed group** (HTTP 403). | The user signed in successfully, but the token has no group matching **Allowed groups**. | Check that the user is a direct member of the exact group name under **Directory → Users/Groups**, that the Aegis allowed group is spelled identically, that the Authentik provider selects the **profile** scope (its default mapping supplies the `groups` claim), and that **Include claims in id_token** is on. If you use a custom scope mapping, add it to the provider's **Scopes** and set Aegis's **Groups claim** to that claim's name. |
| The browser stops with **ERR_TOO_MANY_REDIRECTS** (the page redirected too many times), or Aegis starts answering **too many sign-in attempts; retry shortly** (HTTP 429). | A login loop between Aegis and the outpost. Common causes: the proxy provider's **External host** differs from the Aegis public origin (wrong scheme or hostname), Aegis is not preserving the `Host` header to the outpost, the outpost is not assigned to the application, or the browser is using a different hostname such as HTTP. | Set the proxy provider's **External host** and the Aegis public origin to the same `https://` hostname, keep **Preserve Host** on, assign the application to the outpost, and always open the application through its exact HTTPS origin. Check the outpost logs for its provider's `client_id`. Do not open `/__aegis` or `/outpost.goauthentik.io` paths as Aegis sign-in exceptions. Wait a few minutes for the sign-in attempt limit to reset after fixing it. |

## Automated check with a real Authentik

`tests/authentik-login.py` runs the official Authentik 2026.11.1 server, worker and proxy outpost images on a private internal Docker network with Aegis, PostgreSQL, Redis and two fixture applications. It creates synthetic accounts, groups, clients and secrets for the run, then proves for both setups that:

- a visitor without a login reaches nothing;
- one Authentik sign-in opens Aegis and the application login (Setup 1) or the Aegis gate and proxy outpost (Setup 2);
- a user outside the allowed group is refused;
- identity headers sent by the visitor never reach the application;
- sign-out ends the access.

It removes its containers, networks, volumes and temporary files on exit. It needs Docker and OpenSSL, and the Authentik images are large (about 2.3 GiB), so it is a manual or nightly check and not a required merge check. Run it with:

```sh
docker build -t aegis-waf:authentik-verification .
python3 tests/authentik-login.py --no-build --report /tmp/authentik-login.json
```

The nightly workflow runs the same command against the image it builds. `tests/authentik_login_test.py` guards the workflow, the fixed Authentik version and this guide's troubleshooting text without Docker.
