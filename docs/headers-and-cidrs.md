# Headers, trusted proxies and the bypass list

In **Applications → Edit application**, use **Client identity, trusted proxies and bypass list** for client identity and CIDR exemptions, and **Proxy headers** for header forwarding and custom headers. Identity/exemptions are also available in **Dashboard → Protection settings**. Settings are application-specific, stored in PostgreSQL, audited transactionally, and cached on replicas. Changes propagate through the normal configuration-version refresh without per-request database reads.

## Forwarded identity

By default Aegis sends these upstream headers:

- `X-Forwarded-For`: the resolved client IP, replacing the supplied chain.
- `X-Real-IP`: the same resolved address.
- `X-Forwarded-Host`: the incoming Host value.
- `X-Forwarded-Proto`: actual HTTP/HTTPS, or a valid single `http`/`https` value supplied by a configured trusted HTTP proxy.
- `X-Forwarded-Port`: the incoming Host port, or the standard port for the resolved scheme.

The incoming forwarding/identity headers are discarded before generating these values. `Forwarded`, `CF-Connecting-IP`, `True-Client-IP` and `X-Client-IP` are not passed through as independent identities. Uncheck **Forward validated client headers to the upstream** to omit all managed identity headers. Custom header operations still work when forwarding is off. Existing Host preservation remains a separate setting.

By default the connection peer is the client; no forwarding header is read until at least one trusted proxy is named, and forwarding headers cannot change that. If Aegis receives traffic from a load balancer, list only that proxy's IPs/CIDRs under **Trusted proxy CIDRs** and select the header it sanitizes:

- **X-Forwarded-For:** walk the chain from the trusted transport peer towards the client, stopping at the first untrusted hop. Ignore forged prefixes beyond that hop.
- **X-Real-IP** or **CF-Connecting-IP:** require exactly one header containing one valid IP, supplied by a trusted transport peer.

Resolved identity is used consistently for upstream forwarding, rules, rate limits, logs, captured identity and geolocation. A missing/invalid header from a trusted proxy falls back to its transport address for logging and limiting, and is ineligible for CIDR exemptions. This avoids treating an unidentified external request as a trusted internal client. Direct trusted internal clients should not be indiscriminately included in the proxy-trust list. Trusted proxy addresses are also exempt from the per-address public connection limit, because one proxy address carries many visitors; the total public connection limit still counts their connections ([resource limits](resource-limits.md#http-listeners)).

Access rows written before a request matched a protection policy follow the same rules when their Host names a configured application: an ACME HTTP-01 challenge response and a TLS SNI/Host mismatch resolve the client address through that application's trusted-proxy policy, so behind a trusted proxy they record the verified visitor instead of the proxy. Rows with no configured application to consult are peer-addressed: an unknown hostname and a response while configuration is unavailable record the transport peer, and so does a [framing refusal](request-framing.md) whose Host names no configured application. With no trusted-proxy entry these rows record the peer and no forwarding header is read.

Using Cloudflare DNS for ACME is separate from using Cloudflare as a traffic proxy. Trust headers only from the actual proxy addresses on your request path. Aegis cannot reconstruct original clients behind source NAT without a trustworthy identity source.

### Noticing an untrusted proxy

A request that carries any header that names a client address — `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `Forwarded`, `True-Client-IP` or `X-Client-IP` — while its visitor resolved to the transport peer records a client-header access-row signal: `client_header_untrusted` when the peer is not in the application's trusted proxies, `client_header_mismatched` when the peer is trusted but the header did not supply the client identity. The signal names the header it saw and, when one applies, why it was not read; a request whose resolution stopped before its headers were read is counted with the header alone. `Forwarded`, `True-Client-IP` and `X-Client-IP` are watched for the notice only; they never become identity sources. When the newest up to 1,000 access rows of the last 15 minutes for an application hold at least 20 requests, more than half of them carry either signal, and the requests carrying one come from at most five source addresses, the application's `protection_status` carries an `untrusted_proxy` object with `reason`, `hint`, `window_minutes`, `requests`, `source_addresses` and `client_header_requests` — counts only, never the addresses; the `hint` names the header and reason most often recorded, and keeps the standing advice when the signal carries no reason; `source_addresses` counts the source addresses of the requests that carried either signal, so direct visitors that send no client address header do not affect it. Until the proxy addresses are added to **Trusted proxy CIDRs** with the header they set, and that header is the selected client address header, logs, country rules and flood limits see the proxy address, not the visitor.

### Deployment examples

These examples use documentation ranges; substitute the addresses that actually reach Aegis. Never add visitor ranges to **Trusted proxy CIDRs**: the list authorizes a proxy's identity headers, it does not allowlist its visitors.

- **Cloudflare in front.** Cloudflare connects from its published edge ranges (take the current list from Cloudflare; it changes) and appends the visitor address to `X-Forwarded-For`; it also sends `CF-Connecting-IP`. Put Cloudflare's published IPv4 and IPv6 ranges in **Trusted proxy CIDRs** and select **CF-Connecting-IP**, or select **X-Forwarded-For**: both resolve the visitor, because the walk stops at the right-most untrusted address and never takes a forged prefix. Traffic from any other address is treated as a direct client, so a visitor who finds the origin server cannot choose an identity.
- **AWS Application Load Balancer.** An ALB appends the client address to `X-Forwarded-For` and sets `X-Forwarded-Proto`. List the addresses the load balancer uses to reach Aegis (for example the load balancer subnet `192.0.2.0/24`) in **Trusted proxy CIDRs** and select **X-Forwarded-For**. Because the balancer appends instead of replacing, a forged prefix sits to the left of the visitor and is ignored.
- **AWS Network Load Balancer (TCP).** An NLB forwards TCP and cannot add HTTP headers. Set `PROXY_PROTOCOL=true` (see below) and list the NLB's addresses in **Trusted proxy CIDRs**. The PROXY protocol source becomes the first hop toward the client; a claim arriving from any other address is ignored.
- **nginx in front.** In the `server` or `location` block that forwards to Aegis:

  ```nginx
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header Host $host;
  proxy_pass http://aegis.internal:8080;
  ```

  `$proxy_add_x_forwarded_for` appends the peer address to any incoming chain, the same shape as Cloudflare and an ALB. List nginx's address (for example `192.0.2.10`) in **Trusted proxy CIDRs** and select **X-Forwarded-For**. Replacing the header instead (`proxy_set_header X-Forwarded-For $remote_addr;`) resolves the same visitor. Do not switch to the RFC 7239 `Forwarded` header: Aegis does not read it as an identity source, and strips it before forwarding.

### PROXY protocol for TCP load balancers

For a TCP load balancer that forwards the connection itself, set `PROXY_PROTOCOL=true` on the replicas behind it. Both public listeners (HTTP and HTTPS) then require a PROXY protocol v1 or v2 header on every connection and read it before TLS and HTTP: a connection with a missing, malformed or oversized header is closed before any request is parsed, and a client that cannot send the header cannot reach the listener while the flag is on. The management listener is never wrapped. Leave the flag off anywhere not behind such a balancer.

The address in the header is a claim from the connection peer, honoured only when that peer is in the application's **Trusted proxy CIDRs**, exactly as for a forwarded header. From any other peer the claim is ignored and the transport peer is used. When the claimed hop is itself a trusted proxy, resolution continues into the selected client-address header and stops at the first untrusted address. A header that names no client address (`PROXY UNKNOWN`, v2 `LOCAL`, or an unspecified address family) ends resolution at the transport peer with an unreliable identity, ineligible for CIDR exemptions; the selected client-address header is not read, because the balancer forwards HTTP bytes untouched and any such header on that connection was written by the client. The header supplies only the client address. `X-Forwarded-Proto` is honoured only when the HTTP request arrived from a trusted HTTP proxy: the transport peer with no PROXY protocol header, or a claim whose own address is a trusted proxy (the chained case, where resolution continues into the client-address header). When a claim supplied the client address or named no address, the HTTP bytes came from the client across a TCP load balancer that cannot write headers, so the protocol comes from Aegis's own TLS state and a client-supplied `X-Forwarded-Proto` is ignored. v2 TLVs, UDP and UNIX address families are not used.

### Client TLS fingerprinting (opt-in)

**Client TLS fingerprinting (opt-in)**, under **Client identity, trusted proxies and bypass list** in **Applications → Edit application** or **Dashboard → Protection settings**, is off by default. When enabled for an application, Aegis computes a [JA4](https://github.com/FoxIO-LLC/ja4) fingerprint from the ClientHello of each direct HTTPS connection — the TLS cipher, extension and signature-algorithm choices the client stack actually sends, which header spoofing cannot imitate. Three things follow from the setting:

- Access rows, stdout security events, the CSV/JSON export and retained evidence carry `client_fingerprint` — a keyed HMAC of the JA4 value scoped to that application and the install's encryption key, never the raw fingerprint. The same real client produces the same value; values cannot be correlated across applications or reversed into a JA4 dictionary without the key.
- One additional flood budget is keyed by the fingerprint alongside the per-client-IP budget, using the same rate and burst you configured per client. The same client stack therefore shares one bucket across all source IPs, which catches floods that rotate addresses. It cannot tighten beyond your per-client setting, and Observe records without refusing.
- Plain HTTP requests and handshakes Aegis could not parse simply have no fingerprint: those requests keep the IP-keyed budgets and store no value.

Fingerprints are **more** identifying than IP addresses — a JA4 ties a specific TLS stack and defeats privacy proxies for legitimate visitors too — which is why the setting is opt-in per application rather than a default. Two topology caveats apply before enabling it. Any TLS terminator in front of Aegis (Cloudflare, a tunnel, a load balancer) makes every fingerprint the proxy's, so only enable it on direct-to-origin applications. Clients behind one NAT egress sharing one browser build also share the fingerprint bucket, exactly as they already share the per-client-IP bucket. The same effect applies on any busy homogeneous population: on a direct-to-origin application, N distinct legitimate visitors running the same browser version collectively share ONE fingerprint budget at your per-client rate — an effective per-visitor capacity of 1/N of the per-IP behavior — so enabling fingerprinting with a blocking mode on such an application can rate-limit legitimate traffic quickly. Size the per-client rate for the shared bucket, not per visitor. Browser or client-library updates change the fingerprint over time, and TLS session resumption yields a second stable fingerprint per client (the resumed handshake carries different extensions), so one visitor can legitimately appear under two values. The fingerprint is the primary [client risk](client-risk-scoring.md) identity when a request carries one (the resolved client IP is scored alongside it and evaluated when no fingerprint is present), and no HTTP/2 settings or header-order signal is captured. One deliberate deviation from the FoxIO reference: for TLS 1.3 draft versions the reference emits "00" (unknown) where Aegis uses the highest known supported version — a client toggling draft versions keeps one identity here instead of splitting into several, which is more evasion-resistant for our per-site budget purpose, but it means our values must not be joined against external JA4 intelligence that follows the reference. See [evidence privacy](evidence-privacy.md) and [limitations](limitations.md).

## Scoped CIDR exceptions

The lists accept individual IPv4/IPv6 addresses and CIDRs, separated by newlines, whitespace or commas. Individual addresses normalize to `/32` or `/128`; network host bits are masked. IPv4-mapped IPv6 normalizes to IPv4. At most 128 entries per exemption list and 32 trusted proxy entries are allowed. All-address `/0` entries are rejected; use Off to disable a component.

| List                          | Effect                                                               |
| ----------------------------- | -------------------------------------------------------------------- |
| Trusted proxy CIDRs           | May provide client identity/protocol; grants no protection exemption |
| HTTP flood exempt IPs / CIDRs | Skip client and whole-application flood budgets; consume neither     |
| Anti-bot exempt IPs / CIDRs   | Skip the basic bot detector for matched clients                      |

Each protection exception matches the resolved client IP, not an arbitrary supplied header. Other protection components and declarative WAF rules remain active. Traffic remains visible in logs, request/status totals, map and recent requests. Access metadata records `protection_exemptions` as `http_flood` and/or `anti_bot`; exempt traffic is not itself a suspicious signal. Dashboard and Audit & requests show the reasons even if a different component blocks that request.

For example, to apply flood protection to external clients while excluding your LAN and a trusted office's public IP, enable flood protection, set your rates/bursts, then list the actual LAN CIDRs and that public `/32` in **HTTP flood exempt IPs / CIDRs**. Leave **Anti-bot exempt IPs / CIDRs** empty if those clients should still receive bot checks. No internal ranges are exempt by default.

## Custom headers

The request and response editors each support up to 32 **Set** or **Remove** operations. Set replaces all existing values with the configured value; Remove strips that header. Names are case-insensitive; duplicate/conflicting operations are rejected. Request operations affect upstream requests after security evaluation, so they do not alter incoming rule inspection. Response operations also apply to application blocks, redirects, upstream-error responses and protocol upgrades; they do not change the separate management listener.

Forwarding identity, Host, connection/framing and WebSocket handshake headers are gateway-managed and cannot be overridden through this editor. Use the dedicated forwarding/Host controls. Invalid names, CR/LF values, oversized values and conflicting operations are rejected without replacing working configuration. Static credential/cookie header injection is not supported; names treated as sensitive by the existing secret-field filter are rejected for Set. Removing ordinary authorization/cookie headers is supported. Header configuration is visible to administrators and is not a credential store. Values are not included in audit/service logs.

## API additions

`POST /api/sites` and `PUT /api/sites/{id}` accept optional `headers` and `protection` objects and save the entire application transactionally. Omitting either object on an update preserves its current settings. An explicit empty header object resets custom operations and uses standard forwarding.

```json
{
  "headers": {
    "forwarded_headers": "standard",
    "request_set": { "X-Application": "portal" },
    "request_remove": ["X-Unwanted"],
    "response_set": { "X-Frame-Options": "DENY" },
    "response_remove": ["Server"]
  }
}
```

Protection adds `client_ip_header` (`x-forwarded-for`, `x-real-ip`, `cf-connecting-ip`), `flood_exempt_cidrs`, and `bot_exempt_cidrs`. These can also be saved through `PUT /api/protection-settings/{site_id}` with the existing rate/burst/mode settings. Authentication, CSRF and audit rules are unchanged.

## F5 and other upstream proxies

Trust is configured per application, independently of reusable protection policies. Enter the F5's actual source addresses as seen by Aegis, then select a client-IP header that it supplies and sanitizes. For a sanitized X-Forwarded-For chain, Aegis walks right to left from the trusted connection peer and stops at the first untrusted address. Do not put visitor ranges in the proxy-trust field: trusting a proxy authorizes its identity headers and does not allowlist its visitors or bypass protections. A different application can use the same WAF policy with different trusted proxy settings.

## HSTS and upstream certificate trust

In **Applications → Edit application → HTTPS security**, enable **Enforce HSTS**, choose a max age in seconds (0–63072000) and optionally include subdomains. The form starts with one year; HSTS is disabled by default. Aegis replaces upstream HSTS with this setting on native HTTPS or HTTPS indicated by a configured trusted proxy. Untrusted `X-Forwarded-Proto` cannot enable it. It applies to protected-host responses, including WAF blocks and upstream errors, and does not change the management listener. Trusted HTTPS offload also avoids an HTTP-to-HTTPS redirect loop.

HSTS is browser policy, separate from the proxy's upstream TLS trust. It requires a browser-trusted HTTPS endpoint and does not make a self-signed certificate trusted. Use the existing HTTPS redirect option for initial HTTP visits. Include subdomains only if every affected subdomain supports HTTPS. Aegis adds no preload directive. Disabling the setting does not clear a browser's cached policy; serve `max-age=0` over trusted HTTPS to clear this hostname's policy. Inherited parent/preload policies may still apply. See [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) for browser behavior.

The setting persists in the existing proxy-header JSON as `hsts:{enabled:true,max_age_seconds:31536000,include_subdomains:false}`. Conflicting manual Set/Remove operations on `Strict-Transport-Security` are rejected while this control is enabled. Existing manual header configurations keep working when it is disabled.

For a private/self-signed HTTPS upstream, Aegis must trust its issuing CA (or the appropriate self-signed trust anchor) and verify its hostname. This does not need the upstream's private key and does not reuse a public site's certificate/private key as implicit trust. Use **Applications → Edit application → Upstream TLS** for per-host CA certificates or explicit server-certificate pins, and **Test upstream** to check the current values before saving. A deployment-wide read-only CA bundle through `SSL_CERT_FILE` remains available for operational trust. [Upstream trust and diagnostics](upstreams.md). TLS verification remains enabled.
