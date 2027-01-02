# Deployment and operations

Start with [Getting started](../README.md#getting-started). For Kubernetes, OKD and OpenShift, continue with [Kubernetes and OKD](kubernetes.md). This guide covers Docker Compose and the deployment settings that live outside PostgreSQL. Sites, upstreams, certificates and policies are configured through the web interface or management API.

## Requirements and image

The standard deployment runs the public `ghcr.io/nextgridit-team/aegis-waf:latest` image (`compose.yaml` uses it unless `AEGIS_IMAGE` is set) and PostgreSQL 18 using Docker Compose v2+. Setup code generation requires Python 3; cloning the repository requires Git. The published image is a single multi-platform tag for `linux/amd64` and `linux/arm64`. Raspberry Pi 5 with a 64-bit system has been measured; Raspberry Pi 4 with a 64-bit system should work but is still experimental, and Macs with Apple silicon through Docker are experimental too ([Raspberry Pi and 64-bit ARM](#raspberry-pi-and-64-bit-arm)). Go and Node are needed only for development or source builds.

Memory and CPU depend on policy count, inspection depth, feed size and traffic. A reference installation fronting a handful of applications used about 659 MiB for the application container and 119 MiB for PostgreSQL (`docker stats`, 2026-11-13, Linux/amd64). Treat that as one data point, not a minimum or a capacity guarantee; watch `docker stats` on your own host and size the PostgreSQL volume for your retention window.

The one-line install in [Getting started](../README.md#getting-started) downloads the files, creates the keys and starts Aegis. To set up the same deployment by hand:

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
docker compose up -d --wait
```

Run commands in this directory so Compose finds the intended configuration, secret files and project. Retain its directory/project identity when updating; changing the Compose project name can select a different database volume. See [image publishing](image-builds.md) for build tags and digests.

For a source build instead of the published image:

```sh
docker compose -f compose.yaml -f compose.build.yaml up -d --build --wait
```

### Raspberry Pi and 64-bit ARM

Raspberry Pi 5 Model B (8 GB, 64-bit system) is measured and supported. Raspberry Pi 4 with a 64-bit system should work but has not been tried and is still experimental, as are Macs with Apple silicon through Docker. A 32-bit Raspberry Pi is not supported: the install script stops and asks for a 64-bit system.

Aegis and PostgreSQL used about 210 MiB of memory together in this short test (106 MiB and 70 MiB idle, 127 MiB and 79 MiB under load). Allow at least 1 GB of free memory, because the database grows as it records requests; the install script warns on a Raspberry Pi with less than 2 GB of memory. When many requests are recorded, put the PostgreSQL volume on an SSD: memory cards are slow for database writes. This is general advice for memory cards, not a result of the measurement below.

Measured on a Raspberry Pi 5 Model B (8 GB, 64-bit system, kernel 6.12 with 16 KB pages, system on a memory card) with the published v1.0.2 image and PostgreSQL 18:

| Measure                                                             | Result                                    |
| ------------------------------------------------------------------- | ----------------------------------------- |
| Ordinary requests passed                                            | 3 of 3                                    |
| Recorded attacks blocked (XSS, SQL injection, path traversal)       | 3 of 3                                    |
| Memory of Aegis, idle and under load                                | 106 MiB, 127 MiB                          |
| Memory of PostgreSQL, idle and under load                           | 70 MiB, 79 MiB                            |
| Requests per second through Aegis                                   | 565, no errors                            |
| Time per request through Aegis (half faster than, 95 % faster than) | 6.0 ms, 13.8 ms                           |
| The same application without Aegis                                  | 0.7 ms, 1.8 ms, 4,708 requests per second |
| Highest temperature                                                 | 49 °C                                     |

Read the speed figures with care. Aegis, the database, the test application and the program that sends the requests shared two of the four processor cores, with low priority, because other services run on the device. The test used four connections, small answers, 10 seconds and the default policy, so these are careful lower values and no comparison with other products.

## Production deployment with a pinned digest

The quickstart runs `latest`, which follows every change on main as soon as it is merged and its build has passed. Start with the one-line install in [Getting started](../README.md#getting-started); it updates with one command in the deployment directory:

```sh
docker compose up -d --pull always --no-deps --wait app
```

`--version stable` installs the newest finished release instead; it changes only when a final release is published, and it does not have the newest features yet — the newest finished release does not serve the dashboard over HTTPS automatically from the first start, so on Docker it installs with the dashboard on `http://localhost` for this computer only and prints the tunnel command. A version tag (`--version v1.0.0`) stays on that version until you choose another. To use `stable` or a version tag, set `AEGIS_IMAGE` in `.env` in the deployment directory:

```dotenv
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:stable
```

For the strictest form, use `compose.production.yaml` with a digest-pinned image. It has no image default and no `pull_policy: always`, so a recreate or upgrade only ever happens when you change `AEGIS_IMAGE`; `scripts/deploy-production.sh` refuses to start with anything but a digest reference:

```sh
git clone https://github.com/nextgridit-team/Aegis-WAF.git
cd Aegis-WAF
python3 scripts/bootstrap-secrets.py
```

Find the version tag and its digest to pin from the [GitHub release](https://github.com/nextgridit-team/Aegis-WAF/releases) notes or the registry:

```sh
docker manifest inspect --verbose ghcr.io/nextgridit-team/aegis-waf:<version>
```

Verify the digest's signature before deploying — release images are signed keyless by the release workflow, and the check fails on a tampered or unsigned digest. The check needs cosign 3: the release workflow signs with cosign 3, and cosign 2.x answers `no signatures found` for a signed image because it does not read the signature format cosign 3 writes — that message does not mean the release is unsigned:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/nextgridit-team/Aegis-WAF/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/nextgridit-team/aegis-waf@sha256:<digest>
```

Then deploy (run from the repository root, like the quickstart, so Compose keeps the same project identity and database volume):

```sh
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf@sha256:<digest> \
  scripts/deploy-production.sh
```

### Record, upgrade and roll back

Before you change the image, back up the PostgreSQL database and keep the external encryption key with the backup: an update can change the database schema, and going back to an older image needs the backup ([backups and recovery](#backups-and-recovery)). From the deployment directory:

```sh
umask 077
docker compose exec -T db pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

Then record the digest that is running so you can return to it (run from the deployment directory; the default Compose file provides the service without needing `AEGIS_IMAGE`):

```sh
docker inspect --format '{{.Config.Image}}' "$(docker compose ps -q app)"
```

Upgrade by verifying the new digest with `cosign verify` as above, then redeploying with it:

```sh
AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf@sha256:<new-digest> \
  scripts/deploy-production.sh --force-recreate
```

Roll back by redeploying the recorded digest the same way. Rollback compatibility follows the schema rules in [update and recover](updating.md) and [backups and recovery](#backups-and-recovery): check schema compatibility before downgrading — a rollback to an image older than a schema change needs the database restored from the backup taken before the upgrade. The [release gate rehearsal](operator-verification.md) exercises install, restore, upgrade and rollback of a specific published digest on disposable fixtures if you want to rehearse the whole procedure first.

If a CDN or caching proxy sits in front of the management console, the first update to a build with cache-aware console assets needs one manual step: purge the console's cached files once and reload the page. The page is then revalidated on each load and its scripts and stylesheets use content-hash addresses, so later updates pick up the new build without another purge.

## Setup code

The bootstrap script creates four files in `secrets/`: `database_url`, `postgres_password`, `encryption_key` and `bootstrap_secret`. The `bootstrap_secret` file holds the setup code you enter in the dashboard. It refuses to overwrite a nonempty directory. Keep existing material when restarting or updating an installation.

When `/config` is mounted and writable (common in app-store and container templates), Aegis can start without the script: on first start it creates a missing `encryption_key` and `bootstrap_secret` in `/config`, readable only by its own user (mode 0600). Values set in the environment always win over these files, and existing files are never overwritten. Read the setup code from `/config/bootstrap_secret`; it is not written to the container log and is useless once the first administrator exists. A database that already holds encrypted data is never given a new key: if the key is missing or cannot decrypt the stored data, Aegis stops with a clear message. The container still runs as any non-root user ID with a read-only root filesystem; only `/config` and `/tmp` need to be writable.

The host secret directory has mode 0700; individual mounted files have mode 0444 so a platform-assigned non-root UID can read its container mounts. Keep the host directory private and mount only the secrets each service needs. No persistent application volume is required by the default deployment; PostgreSQL uses the named `postgres` volume.

Open `http://localhost:9090` on the Docker host, read the setup code from `secrets/bootstrap_secret` (or `/config/bootstrap_secret`) locally and complete browser setup. There are no default credentials. Setup creates only the first administrator across replicas; the code cannot reset an existing administrator. Use a unique 14–72-byte password. A new installation also starts with three cautious alert rules (blocked requests, certificates close to expiry, failed certificate renewals) and no destination; without a destination an alert only appears in the dashboard inbox and nobody is notified. Add a destination under Alerts and select it on the rule to be notified or to wake an agent through a signed automation webhook.

## Listener mappings

Aegis terminates TLS itself on the public HTTPS listener. The public HTTP listener redirects to HTTPS per application; the management listener is separate and can use its own TLS. Client TLS fingerprinting (`client_fingerprinting`, off by default) is computed from the ClientHello Aegis itself terminates: any TLS terminator in front of Aegis — Cloudflare, a tunnel, a load balancer — replaces every client fingerprint with the proxy's, so enable it only for direct-to-origin applications. Plain HTTP carries no fingerprint. [Client identity](headers-and-cidrs.md#client-tls-fingerprinting-opt-in).

| Listener          | Inside app container | Default published address |
| ----------------- | -------------------- | ------------------------- |
| Application HTTP  | `8080`               | `0.0.0.0:80`              |
| Application HTTPS | `8443`               | `0.0.0.0:443`             |
| Management        | `9090`               | `127.0.0.1:9090`          |

Set the non-secret `HTTP_PUBLISH`, `HTTPS_PUBLISH` and `MANAGEMENT_PUBLISH` Compose variables to change host bindings. For example, a local test installation using alternative public ports:

```sh
HTTP_PUBLISH=127.0.0.1:18080 HTTPS_PUBLISH=127.0.0.1:18443 docker compose up -d --wait
```

Keep those overrides for subsequent commands, or store them in the deployment's `.env` file. `.env` controls Compose substitutions; it does not automatically pass arbitrary application variables into the container. The base Compose file does not forward `MANAGEMENT_TLS` from `.env`.

HTTP-to-HTTPS redirects target the standard public HTTPS port 443. With alternative test ports, access HTTPS explicitly using its mapped port or provide an external 443 mapping. HTTP-01 always requires public port 80 to reach Aegis's HTTP listener; changing the local mapping alone does not satisfy that requirement. Cloudflare DNS-01 does not need inbound port 80. HTTPS application traffic still needs an appropriate reachable mapping/load balancer.

PostgreSQL is not published on a host port by the supplied Compose file. The application-to-database connection uses the Docker network without TLS. For a remote PostgreSQL service, use verified TLS and an appropriate trusted CA.

## Remote HTTPS management

The default loopback binding is for a browser on the Docker host. A browser on another computer cannot reach it through that computer's `localhost` address. Remote management requires HTTPS: Aegis sets Secure session cookies for every non-loopback management hostname/IP. A plain HTTP LAN URL may display the sign-in page but cannot retain the session.

The cookie behavior is not the whole risk. Serving the management listener plaintext on a non-loopback bind puts the administrator password in the setup and login requests, the session cookie value in every subsequent request, and MCP agent bearer keys in every agent call onto the wire in cleartext, where anything on that network path can read them — browsers dropping the Secure cookie stops the session, not the leaks. When `MANAGEMENT_TLS` is disabled and `MANAGEMENT_ADDR` binds beyond loopback (including the container default `:9090`, which listens on every container interface), Aegis logs a startup warning and shows a banner on the dashboard. The warning clears only when the listener itself stops serving plaintext to other machines: bind `MANAGEMENT_ADDR` to a loopback address, or enable native management TLS (`auto` or `true`) as below. Publishing the port on a loopback host address (the Compose default `127.0.0.1:9090:9090` mapping) does not change the container-side bind, so it does not clear the banner, and a TLS-terminating proxy protects the traffic while leaving the banner in place — Aegis cannot verify encryption that happens outside the listener.

There are three supported paths:

1. **An existing HTTPS reverse proxy.** Give management its own DNS hostname and trusted certificate. Route it directly to the separate management listener on port 9090, preserving the browser's Host header, including its port when applicable. Keep the backend private and reachable only by that proxy. The browser must use the HTTPS hostname. Do not publish management paths through Aegis's protected application listeners. This path can provide HTTPS for first-run setup.
2. **Native management HTTPS from the first start (`MANAGEMENT_TLS=auto`).** With no stored certificate, Aegis serves the management listener over HTTPS immediately using a self-signed certificate generated on first start. Its private key is stored encrypted in PostgreSQL like other certificate keys, so the certificate survives restarts, is shared by replicas and is renewed before it expires. It answers access by hostname and by IP address, where the browser sends no server name. Browsers show a certificate warning until the certificate is trusted; compare the SHA-256 fingerprint in the browser's certificate details with the listener's:
   ```sh
   openssl s_client -connect <management-host>:9090 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
   ```
   Accept the warning once per browser to reach setup and sign in. To replace the self-signed certificate, upload or request a certificate covering the management hostname under Certificates; a matching stored certificate takes over on the next connection without a restart, and the self-signed one remains only as the fallback for addresses and names it does not cover. Setting `MANAGEMENT_TLS=true` afterwards serves stored certificates only and stops minting the self-signed one.
3. **Native management HTTPS with a stored certificate (`MANAGEMENT_TLS=true`).** First complete setup through the local browser or the existing HTTPS management proxy. In Certificates, upload or request a valid certificate covering the management DNS name. A public CA certificate can be obtained using Cloudflare DNS-01 without an existing public application route. Then enable native management TLS as described below.

Native TLS selects a valid certificate from PostgreSQL by management SNI, independently of application hostname assignments. A connection without a server name prefers a stored certificate covering the listener's local address or a loopback name; when none does, `MANAGEMENT_TLS=true` serves the newest currently valid stored certificate, while `MANAGEMENT_TLS=auto` falls back to the self-signed certificate described above. A server name that no stored certificate covers is refused in both modes. `MANAGEMENT_TLS=true` does not mint an automatic certificate and needs a stored certificate before it serves HTTPS. Keep your initial management access available until a matching certificate is stored and the HTTPS listener has been verified.

Create a deployment-local overlay named `compose.management-tls.yaml`:

```yaml
services:
  app:
    environment:
      MANAGEMENT_TLS: "true"
```

Replace `true` with `auto` in the overlay to serve HTTPS with the self-signed fallback from the first start. Set a LAN binding in the deployment's `.env`, replacing the example with the Docker host's actual address:

```dotenv
MANAGEMENT_PUBLISH=192.168.1.10:9090
```

Point your management DNS hostname, for example `waf.example.com`, at that address. Start with the overlay:

```sh
docker compose -f compose.yaml -f compose.management-tls.yaml up -d --wait app
```

Open `https://waf.example.com:9090` using the hostname covered by the stored certificate. A certificate for a domain does not validate an IP-address URL: opening the listener by IP address still reaches the dashboard when a stored certificate exists, but the browser shows a certificate warning unless that certificate covers the address. Certificate replacements refresh without restarting the application. Continue using the overlay and `.env` when updating. In Dockge, apply the equivalent environment/binding changes to its deployment configuration and use its pull/recreate controls.

## MCP agents and the Docker bridge network

Agent (MCP) access enforces its own transport rule: `/mcp` requires HTTPS unless the connection's socket peer is a loopback address. The rule is the security boundary for agent credentials — an MCP key is a bearer credential, and plaintext transport would put it on the wire where anything on the path can read it — so it is never relaxed, including for Docker deployments.

On the default Compose deployment that rule has a consequence which surprises host-side agents. The management listener is published on `127.0.0.1:9090`, but a client on the Docker host connects through that published port, and inside the app container the peer is the Docker bridge network's gateway address (for example `172.31.0.1`), never `127.0.0.1`. A plaintext `http://127.0.0.1:9090/mcp` therefore returns `403 {"error":"HTTPS is required for agent access"}` on an otherwise default install. That is the transport rule working as designed, not a broken key; the dashboard on the same URL has no such rule. The same applies to any agent that reaches the listener across a Docker network. There are two supported paths:

1. **Give the agent a genuine loopback peer.** Run the agent so its connection to the management listener is loopback from the listener's point of view: attach the agent container to the app container's network namespace (`docker run --network container:<app container from docker compose ps> ...`, with the MCP client pointed at `http://127.0.0.1:9090/mcp`), or run the deployment's app service on the host network with the management listener bound to a loopback address (`network_mode: host` with `MANAGEMENT_ADDR=127.0.0.1:9090`) so a host-side agent's loopback connection reaches the listener directly. The agent key's source object then names the loopback address.
2. **Enable native management TLS.** The supported route for a host-side agent without changing the deployment's networking: complete setup, store a certificate covering the management name, enable `MANAGEMENT_TLS` with the overlay above, and point the MCP client at `https://<management-host>:9090/mcp`. With native TLS the transport rule passes from any source, including host-side clients through the published port. Terminating TLS in front of a bridge-published listener does not satisfy the rule — an HTTPS proxy forwarding plaintext HTTP to the container still arrives as a plaintext connection from a non-loopback peer and is refused, exactly as a fronting proxy does not clear the plaintext-listener warning above. Terminate TLS on the listener itself.

Whichever path you use, the agent key's source object must name the address Aegis actually sees ([agent setup](agent-access.md#setup)). On the default Compose deployment with a published management port that is the bridge network's gateway address — find it with `docker network inspect <compose project>_default` (the `Gateway` under `IPAM.Config`; `docker network ls` lists the names); an agent sharing the app container's network namespace appears as the loopback address instead. That gateway address is not guaranteed stable across network recreation — `docker compose down` removes `<project>_default` and a later `up` may draw a different subnet — so re-check it, and update the address object if it changed, after recreating the deployment.

The bundled operator trial harness and the agent-boundary rehearsal use the same pattern as the reference: their agent-facing replica serves management over TLS (`MANAGEMENT_TLS=true`) and the agent connects over HTTPS. See the [operator trial harness](agent-access.md#operator-trial-harness) and [agent boundary verification](operator-verification.md#6-agent-boundary-and-the-simulated-receipt).

## Certificate and upstream connectivity

Aegis uses established Go ACME/DNS libraries inside the application; no Certbot sidecar or shared certificate filesystem is needed. Private keys, account material, jobs and challenge state live in PostgreSQL; secret values are encrypted before storage.

- **Cloudflare DNS-01:** Cloudflare must host the authoritative zone. Supply a scoped API token with Zone Read and DNS Edit through the dashboard. Outbound HTTPS to Cloudflare/the CA and public DNS resolution/propagation checks must work. Exact names and wildcard certificates are supported. See [Cloudflare setup](cloudflare.md).
- **HTTP-01:** Public A/AAAA records and port 80 must reach the HTTP listener. Challenges are available through every replica, before any application exists, and bypass application redirects/protection. HTTP-01 does not issue wildcards.
- **Private upstream CAs:** Configure per-host trust in **Applications → Upstream TLS**, then click **Test upstream**. [Trust and diagnostic guide](upstreams.md). Private ACME CAs or deployment-wide operational trust can still use a read-only combined CA bundle and `SSL_CERT_FILE`. Upstream HTTPS verification remains enabled.
- **Upstreams:** Supply an HTTP(S) URL reachable from the app container. Container `localhost` is the app itself. Use a reachable host/service address or attach the app to the upstream's Docker network. Exact route hostnames are configured in Applications; wildcard certificate coverage does not create wildcard routes.

Renewals begin before expiry using the shorter of 30 days or one-third of certificate lifetime by default. Set a per-certificate **Automatic renewal window (days)** in Certificate inventory → Details, or leave it blank to retain that default. Windows equal to or longer than the entire certificate lifetime fall back to one-third of its lifetime. See [renewal settings](certificates.md#automatic-and-on-demand-renewal). Failed jobs retain the existing certificate and retry with backoff from one minute to 24 hours. Issuance errors and Retry now are visible in the dashboard. A certificate that eventually expires is no longer eligible for TLS selection.

## Multiple replicas

Every replica runs the same complete application image. Give replicas the same database URL, external encryption key and key identifier. Sessions are server-side in PostgreSQL and work across replicas without sticky sessions. Database-backed locks coordinate certificate issuance and feed jobs; HTTP flood budgets use local memory by default or optional Redis/Dragonfly shared counters.

The supplied Compose file publishes fixed host ports and starts one app replica. Running `--scale app=2` against those unchanged bindings causes port conflicts. For multiple replicas on one host, use a deployment configuration without per-replica fixed public port bindings and place an external load balancer in front. On separate hosts, map ports for each replica normally.

For TLS termination at Aegis, use TCP pass-through on public HTTPS. HTTP-01 requests must also reach Aegis over public port 80. Keep management on a separately controlled listener. When a proxy supplies client-IP headers, configure only its actual trusted IPs/CIDRs per application; trust is not inferred from private address ranges.

PostgreSQL advisory locks require direct or session-pooled connections; transaction pooling is not supported. Each replica permits up to 20 database connections, including one reserved by active issuance. Size PostgreSQL capacity for the replica count. Keep replica clocks synchronized for certificate/rule expiry checks. See [snapshot behavior](#health-and-database-outages) and [identity settings](headers-and-cidrs.md).

The [high-availability reference deployment](high-availability.md) puts this together as a worked topology — two replicas behind a TCP load balancer with PROXY protocol and readiness checks, shared counters, a PostgreSQL recovery approach, and a rehearsed failure runbook with measured results.

## Runtime and bootstrap settings

The image runs as UID/GID 10001 by default and supports platform-assigned non-root UIDs. Internal listeners use unprivileged ports. Compose sets a read-only application root, a 32 MiB `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges` and a 25-second stop grace period. No privileged mode, host networking, Docker socket or separate worker image is required.

| Application environment                       | Required / default                                                                                                  |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL` or `DATABASE_URL_FILE`         | Required unless the separate settings below are used; PostgreSQL URL, use `sslmode=verify-full` for verified remote TLS |
| `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME`, `DATABASE_USER`, `DATABASE_PASSWORD` or `DATABASE_PASSWORD_FILE` | Alternative to `DATABASE_URL`; port defaults to `5432`, the password is used literally so any character works, and mixing this form with `DATABASE_URL` or `DATABASE_URL_FILE` is refused |
| `ENCRYPTION_KEY` or `ENCRYPTION_KEY_FILE`     | Required unless generated in `/config`; base64 encoding of exactly 32 random bytes                                    |
| `ENCRYPTION_KEY_ID`                           | `primary`; must match the stored key identifier and other replicas                                                  |
| `ENCRYPTION_KEY_PREVIOUS`                     | Unset; read-only previous-key ring for rotation, `id:base64` pairs, at most 4 (see below)                            |
| `BOOTSTRAP_SECRET` or `BOOTSTRAP_SECRET_FILE` | Required unless generated in `/config`; at least 32 characters, used for first-run setup                             |
| `HTTP_ADDR`                                   | `:8080`                                                                                                             |
| `HTTPS_ADDR`                                  | `:8443`                                                                                                             |
| `MANAGEMENT_ADDR`                             | `:9090`                                                                                                             |
| `MANAGEMENT_TLS`                              | `false`; `false` serves plaintext, `true` requires a stored matching certificate, `auto` adds a self-signed certificate generated on first start |
| `PROXY_PROTOCOL`                              | `false`; when set, the public HTTP and HTTPS listeners require a PROXY protocol v1/v2 header on every connection (see [headers and CIDRs](headers-and-cidrs.md)) |
| `SECURITY_EVENT_USER_AGENT`                   | `false`; when true, live request stdout events include a bounded, control-character-escaped `user_agent` (see [logging](logging.md) and [evidence privacy](evidence-privacy.md)) |
| `MAX_OPEN_CONNECTIONS`                        | derived; the memory budget is a quarter of the container memory limit at a 128 KiB budget per connection, clamped 64–1,000,000, and capped afterwards at 75% of the open-file limit, which can lower the total further, even below 64; 4096 without either limit; bounds open connections across both public listeners, management is excluded (see [resource limits](resource-limits.md#http-listeners)) |
| `MAX_CONNECTIONS_PER_ADDRESS`                 | derived; one eighth of `MAX_OPEN_CONNECTIONS` (64–1024, never above the total); configured trusted-proxy addresses are exempt (see [resource limits](resource-limits.md#http-listeners)) |
| `MANAGED_ENGINE_MEMORY`                       | `4294967296`; memory budget for compiled managed-signature engines, 67108864–68719476736 bytes (see below)          |
| `RULE_FEED_SOURCE_LIMIT`                      | `2000`; rules a rule-feed source may grow to, 1–2000 (see below)                                                    |
| `COMMUNITY_RULE_BUDGET`                       | `2000`; total stored catalogue rules workspace-wide, 1–20000 (see below)                                            |
| `TMPDIR`                                      | `/tmp` in the image                                                                                                 |
| `SSL_CERT_FILE`, `SSL_CERT_DIR`               | Optional operational CA trust settings                                                                              |
| `SNAPSHOT_CACHE_FILE`                         | Unset; opt-in absolute path to encrypted recovery snapshot                                                          |
| `SNAPSHOT_CACHE_MAX_AGE`                      | `24h`; positive and no more than `168h`                                                                             |
| `DATABASE_VOLUME_PATH`                        | Unset; absolute path to a folder on the database volume for storage-pressure free-space sampling; the volume reads `unavailable` when unset or unreadable |
| `FORWARD_ALLOW_LINK_LOCAL`                    | `false`; when set, the forwarding dial skips the refused-destination guard entirely (see [Upstreams](upstreams.md)) |
| `FORWARD_USE_ENV_PROXY`                       | `false`; route forwarded traffic through `HTTP(S)_PROXY` when set                                                   |

Set these in the container environment through your deployment configuration. Defining both a secret variable and its `_FILE` variant is an error, and an empty setting counts as not set so app-store forms can pass empty fields. When `/config` exists and is writable, a missing `encryption_key` or `bootstrap_secret` is created there on first start; environment values always win. Only bootstrap/operational configuration belongs here; application settings belong in PostgreSQL. Changing the key or key identifier requires the rotation procedure below; changing either alone strands the rows it sealed.

### PostgreSQL TLS

`sslmode` in the database URL sets the transport level. `disable` sends no TLS; the supplied Compose deployment uses it for the private app-to-PostgreSQL container network. `require` encrypts the connection without verifying the server certificate, unless a root certificate is configured (`sslrootcert` or `~/.postgresql/root.crt`), in which case it verifies the certificate chain like `verify-ca`. `verify-ca` verifies the certificate chain against `sslrootcert` without checking the host name; with no root certificate configured it verifies the chain against the system roots and also checks the host name, like `verify-full`. `verify-full` verifies both the certificate chain and the host name. Use `sslmode=verify-full` with `sslrootcert` for verified remote PostgreSQL; `sslrootcert=system` verifies against the system roots and checks the host name. The separate `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME`, `DATABASE_USER` and `DATABASE_PASSWORD` form connects with `sslmode=disable`; use `DATABASE_URL` when TLS is required.

### Encryption key rotation

Every sealed secret stores the key identifier that sealed it, so a deployment can move to a new encryption key without downtime. The primary key (`ENCRYPTION_KEY` + `ENCRYPTION_KEY_ID`) is the only key that seals new material; `ENCRYPTION_KEY_PREVIOUS` configures a read-only ring of previous keys that reads resolve first. Rotate like this:

1. Generate the new key: `openssl rand -base64 32`. Pick a new identifier, for example `2026-12`.
2. Deploy the new pair as `ENCRYPTION_KEY` / `ENCRYPTION_KEY_ID`, and move the old key into the ring: `ENCRYPTION_KEY_PREVIOUS=old-id:base64-of-old-key`. Both keys configured means every row stays readable while the background rotation worker re-seals old rows onto the new key in bounded batches.
3. Watch progress with `GET /api/key-rotation` (management API, administrator session): `rows_remaining` counts rows still sealed by ring keys and `resealed_total` counts completed moves. Restarts, failures and database restores are safe mid-rotation — each row moves in its own transaction, so the worker resumes from whatever is stored.
4. When `rows_remaining` is empty across all tables and `unknown_key_ids` is empty, removal is permitted: deploy again without the old entry in `ENCRYPTION_KEY_PREVIOUS`.
5. Rollback: until the old key is removed from the ring, rotation reverses by making the old pair primary again and ringing the new key. Rows sealed during rotation stay readable because the ring resolves them.

Removing a key from `ENCRYPTION_KEY_PREVIOUS` while rows still use it is refused: initialization fails with the tables and row counts named, refresh stays unavailable and `GET /api/key-rotation` reports the stranded identifiers under `unknown_key_ids`. Restore the key or delete the affected rows. A database backup taken mid-rotation restores fine while both keys remain configured — the ring resolves the old-key rows and the worker drains them again.

### Connection admission and container memory

Each public listener (HTTP and HTTPS) admits a connection only while the shared public total and the per-address count are under their limits (`MAX_OPEN_CONNECTIONS`, `MAX_CONNECTIONS_PER_ADDRESS`) and the container has memory headroom; the check runs before PROXY protocol parsing, TLS, fingerprinting, framing and inspection, so a refusal closes the socket without a handshake, access row or per-connection log line. The management listener is not wrapped by the public limiter and keeps its own connections and file-descriptor reserve. Addresses configured as trusted proxies are exempt from the per-address limit because one proxy address carries many visitors; the total limit still counts their connections. Defaults come from the [resource limits measurement](resource-limits.md#measuring-the-bounds).

When a finite container memory limit is readable (cgroup v2 `memory.max`, v1 fallback), the process lowers the Go runtime memory limit to 85% of it unless `GOMEMLIMIT` is set, and public connection admission refuses new sockets once memory use reaches 90% of the limit until it falls below 85%. Refusals by total, per-address or memory are counted in `GET /api/status` and Prometheus and raise the `connection_limit_reached` alert when an operator enables a rule for it.

Admission state is per replica and held in memory: a restart starts with zero open connections and zero refusal counters. A refused connection is closed before any request is read, so it writes no access row and no per-connection log line, and the dashboard has no panel for these refusals: read `connections` in `GET /api/status` or the metrics endpoint (`aegis_open_connections`, `aegis_connection_limit`, `aegis_connection_limit_per_address`, `aegis_connections_refused_total` by `reason`, `aegis_connection_memory_pressure`), or enable a `connection_limit_reached` alert rule. A client that opens a new connection for every request can exhaust its own machine's local TCP ports before any Aegis limit applies; the [Troubleshooting](#troubleshooting) table describes what that looks like and which knobs control it.

### Managed-signature engine memory budget

`MANAGED_ENGINE_MEMORY` (bytes, default 4294967296 = 4 GiB, range 64 MiB–64 GiB) is the memory budget for the managed-signature engines each replica keeps resident. Policies whose options differ only in mode, thresholds, exclusions (including scoped), allowed methods, allowed content types or streaming window share one engine — those are applied per transaction — so a policy count is never the limit; only compile-relevant differences (signature set, paranoia level, engine body limits, media types, engine-level switches) compile a separate engine. Each engine costs roughly 54 MiB of resident memory and about 45 ms to compile on first use (see the [compile benchmark](benchmarks.md) — cost scales linearly). Engines compile on demand and evict least-recently-used inside the budget; a request for an evicted engine recompiles it, and while an engine compiles, Observe allows the request and Block answers 503 — inspection is never skipped. The dashboard's managed-signature chip and `GET /api/policy-capacity` report the budget, estimated resident bytes, engine count, evictions and recompiles, and say what to add under pressure (more memory or another replica) instead of refusing a save. The default 4 GiB holds roughly sixty bundled CRS engines; size it against the host's memory, and a host that has OOM'd should not raise the budget without headroom. Encrypted snapshot caches store signature sets and validated options, not engines; the count-based restore check is gone and engines compile on first use after a restore.

### Community rule budget

`RULE_FEED_SOURCE_LIMIT` (1–2000, default 2000) bounds the rules a single rule-feed source may grow to — workspace catalogues and application feeds alike, signed official or untrusted custom. `COMMUNITY_RULE_BUDGET` (1–20000, default 2000) bounds the total rules stored across workspace catalogue sources. An import that would grow past a cap is refused inside the sync transaction: the source records the error with the counts, keeps its last-good catalogue and retries every 12 hours — never partial application, never silent truncation. Caps bound growth, not incumbents: an over-cap source still accepts same-size replacement releases and can shrink. Each stored rule carries its spec plus metadata (at most a 64 KiB member; typically a few kilobytes), so raising the budget trades catalogue coverage for storage and sync work, roughly linearly. The Rules page shows every source's `N of M rules stored` count with an over-cap warning, `GET /api/policy-capacity` reports the budget, and a `feed_stale` alert carries any refusal with its numbers. The bundled community catalogue ships inside the image and seeds regardless of the caps; lowering them below the official source's current size pins that source to its last synced release until the cap is raised.

## Administrator and certificate security

Passwords use bcrypt cost 12. Sessions contain 256-bit random tokens; PostgreSQL stores their SHA-256 hashes, expiry, CSRF state, source address and user agent. Sessions expire after 12 hours, and logout revokes them centrally. Cookies are HttpOnly and SameSite=Strict, with Secure required outside loopback. Management mutations require a same-origin request header and the current CSRF token; setup/sign-in have database-backed throttling, and second-factor attempts share it.

Administrators carry one of three roles — owner, operator or read-only — enforced by the gateway on every request: read-only can read but not mutate, operators run the workspace, and only owners manage administrator accounts or mint MCP keys. The bootstrapped administrator is an owner. Password changes, MFA changes and password recovery revoke every session for the account. See [administrator accounts](security.md#administrator-accounts) for the MFA and recovery design.

### Administrator password recovery

Recovery is host-side by design; there is no email flow and no unauthenticated token creation. On the Docker host, with the deployment's `DATABASE_URL` available:

```sh
docker compose exec -T app aegis-waf reset-admin-password -username alice -minutes 15
```

The command prints a single-use token that expires within the chosen lifetime (1–60 minutes). Redeem it in the dashboard's recovery form or at `POST /api/reset-password` with a new 14–72 byte password. Redemption rotates the password, clears MFA enrollment (the escape hatch for a lost authenticator with no remaining recovery codes) and revokes every session; the event is audited as `administrator.password_reset`.

PEM upload checks supported key format, key/certificate correspondence, certificate dates, adjacent chain signatures, server-auth usage and hostname coverage on assignment. Upload the leaf first, followed by intermediate certificates. PKCS#8, PKCS#1 RSA and SEC1 EC unencrypted private-key PEM formats are supported. Upload validation does not establish public trust or check revocation. Replacements commit transactionally and failed validation preserves the active certificate. Private keys are encrypted with AES-256-GCM before PostgreSQL storage and are never returned by normal read APIs. Public certificate chains and ordinary configuration/logs are not encrypted by this application layer.

ACME workers poll every five seconds, coordinate using per-certificate session advisory locks and fence stale completion writes. Attempts have a five-minute execution bound; interrupted orders remain in history and retries start fresh orders. External CA/DNS requests cannot be made atomic with database commits, so abandoned external operations can require recovery. Existing valid certificates remain active when renewal fails.

## Health and database outages

`/livez` and `/readyz` exist only on the management listener. `/livez` reports that the process is alive. `/readyz` answers 200 once an active configuration is loaded and, when any enabled application's policy binding or open canary resolves a managed-signature engine, every distinct engine key has been loaded once since startup; a start from the sealed recovery cache follows the same rule, and a configuration change that becomes active while the load is still running is included before `/readyz` answers 200. A failed engine build is logged and counts as attempted, so one broken policy does not hold readiness back. Once a replica has reported ready, later configuration changes do not make `/readyz` fail again. Replicas with no enabled applications, or none using managed signatures, are ready as before. The image's built-in healthcheck supports its HTTP, `MANAGEMENT_TLS=true` and `MANAGEMENT_TLS=auto` modes. Authenticated `/api/status` reports refresh health, loaded version, log drops, worker panic counts and optional cache state.

| Condition                                           | Behavior                                                                                                                                                                |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Initial startup with PostgreSQL available           | Embedded additive schema initialization runs under a database lock; a database already at the current schema version skips the schema statements, a setup that PostgreSQL aborts as a deadlock victim against another replica's workers is retried a bounded number of times, and every worker waits for initialization before it queries the database. Readiness succeeds after a complete snapshot loads and the managed-signature engines its enabled applications and open canaries reference have loaded. |
| Database loss after configuration loads             | Cached routes, TLS certificates and rules continue; failed refreshes preserve the complete last snapshot. Readiness remains available.                                  |
| Administration/sign-in/HTTP-01 during database loss | These still depend on PostgreSQL and report failures; they cannot be served from a proxy snapshot.                                                                      |
| New/restarted default replica during an outage      | Remains unready until PostgreSQL becomes available.                                                                                                                     |
| Explicitly enabled sealed recovery cache            | May restore a valid, recent encrypted snapshot and become ready before database recovery once its cached engines load; stale/invalid files are ignored. See [cache requirements](snapshot-cache.md). |

Replicas poll configuration versions every two seconds. Loading/compiling a changed snapshot can add time, particularly for a new managed signature configuration. Expired certificates are rejected and standalone rule expiry is checked on the request path even if refresh is unavailable.

SIGINT/SIGTERM stop accepting requests, allow up to 15 seconds for HTTP draining, cancel ACME work and attempt to flush queued access logs. Long-lived upgraded connections end when the process exits. Recoverable background-worker panics are contained and retried; fatal runtime failures such as out-of-memory termination still require process restart.

## Backups and recovery

Back up PostgreSQL plus the deployment's external encryption key, secret files and Compose/overlay settings. If `/config` is mounted, include that folder in the same backup: `encryption_key` there decrypts sealed values stored in the database (certificate private keys, saved credentials, TOTP secrets), so a database restore without the matching key loses them, and a restarted deployment refuses to create a new key over existing encrypted data. Restoring the key without the database loses the configuration it protects, so keep the two backups together and protect the recovery copy of the encryption key separately from the database backup. Database dumps also contain unencrypted configuration, metadata and any retained evidence; protect them accordingly.

An example logical database backup, from the deployment directory:

```sh
umask 077
docker compose exec -T db pg_dump -U aegis_waf -d aegis_waf -Fc > aegis-waf.dump
```

If you mounted `/config`, copy it beside the dump in the same protected backup, for example `tar -C /path/to/data -czf aegis-waf-config.tgz config`. Restore both together.

Use your normal PostgreSQL backup/restore process and test restoration into an isolated deployment with the original encryption key and matching key identifier. A backup taken mid-key-rotation also needs the previous key in `ENCRYPTION_KEY_PREVIOUS` until its rows re-seal (see [Encryption key rotation](#encryption-key-rotation)). Restore database state and deployment secrets together. A database dump alone cannot recover private keys; an optional snapshot cache is not a substitute for database backups. Do not rerun bootstrap generation to replace lost keys.

### Configuration bundles (export/import)

`GET /api/config-export` on the management listener downloads a versioned, secret-free JSON bundle of the deployment's configuration: sites and hostnames (including whether each application required an access gate and its open-path sign-in exceptions), public certificate chains, policies with revisions and assignments, custom rules, curated managed-set references, rule-feed selections, address objects and groups, per-site header/protection/traffic settings, alert rules and the non-secret global settings. Private keys, ACME account keys, DNS and provider credentials, the Cloudflare edge connection token, notification channel payloads, rate-state passwords, agent key material and administrator rows are never exported; the bundle states this in its `secrets` field. Treat bundle files as restricted artifacts even without secrets — they contain hostnames, policy shapes and address objects. The routes require an administrator session and are not available to MCP agent keys.

`POST /api/config-import` with `{bundle, dry_run}` validates and applies a bundle in one transaction, using the same validation the dashboard APIs apply — including the checks that only appear on write paths: the audit-retention forensic floor, the address inventory caps and the typed re-marshal of per-site traffic settings. Certificates in the bundle must be currently valid at import time; an expired certificate is rejected by name (renew on the source deployment and export again). A site whose restored certificate carries no key material has its HTTPS redirect forced off — the import report says so — because the redirect would send visitors to an SNI that cannot complete a handshake. Run `dry_run:true` first: it reports the create/update/skip diff per section, the per-application recovery checklist and mutates nothing. Unknown or newer bundle versions (and bundles from a newer database schema) are rejected with a clear error — re-export from a matching release rather than hand-editing the `bundle_version` field. The bundle format is version 3: version 3 records each application's required access gate (`access_required`) and open-path sign-in exceptions (`access_exceptions`); version 2 bundles still import (they carry the access-gate marker but no exceptions); version 1 bundles still import (they carry no marker, so an import cannot detect a missing gate from them; re-export from the source deployment on a release that writes version 3 before restoring). A restore applies exceptions only when the source required access and the target already has an enabled gate, and never makes an application more open than the bundle described. Entities merge by natural identity: importing never deletes configuration that the bundle does not mention.

Restore drill (reproducible, and run as a regression test in the Go suite — `TestConfigExportImportRestoreDrill`): export a configured deployment, import the bundle into an isolated empty deployment, verify that the restored application is disabled and recovery pending with nothing routed, then restore the certificate private key, enable the application, and verify that the restored deployment loads its configuration, proxies the same requests, enforces the same block decisions and compiles the same rule counts. A bundle complements the PostgreSQL dump for moving or reconstructing a deployment; it does not replace it, because runtime data and sealed secrets are out of scope.

### Restored applications in recovery

A secret-free bundle cannot carry the parts of an application that make its traffic safe: certificate private keys, and the identity-provider and application-access settings behind its login gate. An application whose restore is missing a security dependency is therefore restored **disabled, with a recovery-pending state**, and serves no application traffic on HTTP or HTTPS:

- A certificate private key is missing when the restored application references a certificate whose row on this deployment has no sealed private key (restored certificates carry the public chain only). A restored application that had an access gate is missing it until an enabled identity provider and enabled application-access gate are configured on this deployment.
- `recovery_pending` and `recovery_dependencies` on each site (`GET /api/sites`) hold the state and a per-dependency checklist of what is missing, why and how to restore it. The import result (`POST /api/config-import`, in `dry_run` and apply) carries the same checklist under `recovery`, one entry per application; the dashboard shows it under **System → Configuration backup** and on the application page.
- Restoring the item clears it: uploading the private key (or ACME renewal) clears the certificate dependency, and saving an enabled access gate with an enabled provider clears the access-gate dependency. When no dependency remains, the application can be enabled normally.
- Serving without a missing item is a separate, explicit action: `POST /api/sites/{id}/recovery/waive` with `{"reason":"...","kinds":["certificate_key","access_gate"]}` waives the named pending dependencies, audits each as `site.recovery_waived` with the administrator and the reason, enables the application once nothing remains pending (an application the bundle exported disabled stays disabled), and turns off HTTPS redirect when a keyless certificate is waived so plain HTTP serves. Without a waiver, enabling a recovery-pending application is refused with 409.

A complete PostgreSQL backup restored together with its original encryption key is unaffected by this state: private keys and access settings are in the database, so applications load enabled with nothing pending. The full recovery path stays the recommended method.

After a bundle restore: re-upload private keys (or trigger ACME renewal) for every certificate you want to serve TLS with — restored certificates carry the public chain only; custom header values travel in the bundle in cleartext — keep bundle files restricted; re-enter notification destination payloads, provider credentials and rate-state credentials, which are sealed per deployment; re-link alert-rule destinations by channel name if you create the channels first; and let rule feeds re-sync their catalogues from their source URLs. Identity provider (OIDC/LDAP) and application-access settings are not carried in the bundle; reconfigure them after restore and enable each recovery-pending application as its checklist clears.

Aegis has no external backup integration: it does not schedule, upload or verify backups of the database or of configuration bundles, and it does not track last-backup age. Whatever backup cadence you run (cron, PostgreSQL tooling, or the export above), verify it externally — the tested restore drill above is the supported way to prove a backup restores a serving deployment.

Use **System → Logs & retention** for the two retention windows: traffic logs and captured samples keep 24 hours by default on new installations (existing installations keep their stored value; 1–8,760 hours configurable), while administrative audits keep a separate forensic window of 720 hours by default that is never allowed below the traffic window. Existing access/audit records are exported to stdout before cleanup. Outages/backlogs can delay deletion; backups have independent retention. The supplied Compose app logging driver rotates at 100 MB × five files by default (`AEGIS_DOCKER_LOG_MAX_SIZE`, `AEGIS_DOCKER_LOG_MAX_FILES`); this size limit is independent of database hours. Docker does not automatically archive rotated logs. Configure your collector/SIEM for longer history, and recreate the app after driver-setting changes. See [logging](logging.md), [privacy](evidence-privacy.md) and [encryption](encryption-at-rest.md).

For updates, pull/recreate only the app while retaining the database and secrets; the one-line install updates with one command ([Update and recover](updating.md)). To go back to an earlier build, pin `AEGIS_IMAGE` to a version tag or digest, check schema/feature compatibility before downgrading, and keep all replicas CRS-capable before enabling a managed set. A build that predates managed signatures cannot enforce those policy settings. [Image builds](image-builds.md) describes the publishing schedule and tags.

## Troubleshooting

| Symptom                                                            | Check                                                                                                                                        |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign-in page loads but login does not persist on a LAN IP          | Use HTTPS. `MANAGEMENT_TLS=auto` works by IP address or name after accepting the self-signed warning; otherwise use the HTTPS management hostname. Plain remote HTTP cannot retain Secure cookies. |
| Setup code rejected                                              | Use the file from this deployment and check whether an administrator already exists. The code does not reset an account.                     |
| Port already allocated                                             | Change the deployment's publish variables or remove the conflicting listener. Preserve public port 80 reachability if using HTTP-01.         |
| Public HTTP returns 421 or TLS handshake fails for an unknown name | Configure the exact application hostname and a valid covering certificate. Unknown hosts are intentionally rejected.                                     |
| HTTPS upstream cannot be reached                                   | Check container DNS/network access, upstream hostname/certificate trust and the URL. Do not use container localhost for a different service. |
| CRS blocks uploads or ordinary requests                            | Start in Observe, inspect rule IDs and tune the selected policy. Enforcing oversized bodies returns 413.                                     |
| A script gets connection resets or a request with no answer, and the next request still fails after an Aegis restart | The client machine has used up its local TCP ports: its ephemeral port range (about 28,000 ports by default on Linux) stays in `TIME_WAIT` for about a minute after each connection closes, so a script that opens a new connection for every request runs out and further connections fail before they reach Aegis. Reuse connections (keep-alive), pace the script, or tune `net.ipv4.ip_local_port_range`, `net.ipv4.tcp_tw_reuse` and `net.ipv4.tcp_timestamps` on the client. Nothing reaches Aegis, so no access row, log line or dashboard entry exists, and an Aegis restart does not clear the client's sockets. Aegis's own connection limits are `MAX_OPEN_CONNECTIONS` and `MAX_CONNECTIONS_PER_ADDRESS`, and their refusals are counted in `GET /api/status` and Prometheus ([connection admission and container memory](#connection-admission-and-container-memory)). |
| Fresh deployment never becomes ready                               | Check database access, secret-file readability and app logs. The default startup needs PostgreSQL.                                           |

Use `docker compose ps` and `docker compose logs --tail 100 app` to inspect operational status. Sanitize any logs before sharing them in an issue.

## Optional shared counters

The default Compose deployment remains two containers. For cluster-wide flood and bot-frequency budgets, use an existing private Redis/Dragonfly endpoint or add `-f compose.redis.yaml`, then configure **System → Rate-limit state**. PostgreSQL remains authoritative for configuration and protection definitions. See [shared counters, failure behavior and latency](shared-rate-state.md).
