# Cloudflare DNS-01 certificates

Cloudflare DNS-01 verifies domain ownership by creating a temporary public DNS TXT record. It does not require inbound port 80 and supports wildcard certificates. Cloudflare must manage the authoritative DNS zone. The site's web traffic does not need to pass through Cloudflare.

1. Create a Cloudflare API token with **Zone → Zone → Read** and **Zone → DNS → Edit**, scoped to the zones Aegis should manage. Use an API token, not the global API key or an Origin CA key. See [Cloudflare token creation](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) and [lego's provider permissions](https://go-acme.github.io/lego/dns/cloudflare/).
2. In Aegis, open **Certificates → Request certificate**. Enter your domains, email, and Cloudflare API token. Accept the CA terms and click **Request certificate**. No separate account or DNS-provider setup is needed. The default is Let's Encrypt production with Cloudflare DNS-01.
3. Aegis registers or reuses the CA account, encrypts and saves Cloudflare access for renewal, and queues issuance. Saved email/credentials are offered automatically on later requests. Confirmed setup steps are reused after an error; entered domains and other form values remain available for retry.
4. Watch issuance status. Once valid, attach the certificate to an application. Include both `example.com` and `*.example.com` if you need the apex and its subdomains. Proxy routing still uses exact names.

**Advanced options** contains staging/custom CAs, HTTP-01, and an optional certificate name. Staging is labeled as testing-only. **Certificate authorities → DNS providers** remains available for credential rotation and management, but it is not a prerequisite to requesting a certificate.

The simplified flow was reviewed against [acme.sh's Cloudflare workflow](https://github.com/acmesh-official/acme.sh/wiki/dnsapi#1-cloudflare-option): domain inputs and DNS access are supplied once, with saved settings reused for issuance and renewal. Aegis uses the existing Go ACME client and lego provider rather than shell commands.

Tokens are encrypted with the external application key using AES-GCM and are never returned by read APIs. Editing a credential with an empty token keeps the existing token; entering a new token rotates it for subsequent issuance/renewal attempts. In-use credentials cannot be deleted. Tokens are not written to audit entries or normal service logs. Never place them in rule evidence or ordinary access logs.

Issuance and renewal reuse Aegis's database-backed jobs, account keys, advisory locking, backoff, and atomic certificate replacement. Cloudflare TXT creation uses the established lego Cloudflare provider. Aegis persists created record IDs so cleanup can recover across replicas or restarts; cleanup only removes those owned records, and preserves unrelated TXT records. Failed cleanup is retried, with stale records eligible for background cleanup after ten minutes. Certificate details show pending cleanup. An interruption between the external API creating a record and PostgreSQL persisting its ID cannot be made atomic; the adapter attempts immediate deletion on persistence failure.

The gateway needs outbound HTTPS to Cloudflare and the selected ACME CA, and DNS connectivity. TXT propagation checks use public recursive resolvers (1.1.1.1 and 8.8.8.8) with a two-minute bound to avoid accepting private split-DNS data. Local DNS policies or public CNAME delegation can affect discovery; investigate the public `_acme-challenge` records if validation times out. Permission and validation failures appear in job status and retry without replacing a working certificate. Start with the CA's staging environment before production.

No additional worker container, Docker socket, or local persistent application storage is needed for this integration. There is no Certbot service in this deployment; the application reuses its existing ACME client and lego's DNS-provider implementation.

Automated tests exercise encrypted credential APIs, a DNS-01 CA fixture with simulated Cloudflare records, wildcard issuance, replica coordination, cleanup and abandoned-record recovery, and renewal failure preservation. Browser tests cover credential management, challenge selection, and form preservation; Pebble still verifies real HTTP-01 issuance. Live Cloudflare/Let's Encrypt issuance requires the deployment owner's actual scoped token and domain and is not claimed by those fixtures.

## Renew on demand

Open **Certificates → Details → Renew now** on an ACME-managed certificate. Aegis queues issuance immediately, even before the normal renewal window, reusing its saved ACME account, challenge method and encrypted Cloudflare credential. You do not need to re-enter the token. The existing certificate remains in use until a valid replacement and new private key are committed and replicas refresh their TLS snapshots. An active queued/running/retry job prevents duplicate renewal jobs; use **Retry now** for a failed job. CA issuance limits still apply. Uploaded PEM certificates offer manual replacement instead.
