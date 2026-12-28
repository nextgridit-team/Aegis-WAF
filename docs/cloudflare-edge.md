# Cloudflare edge connection

Aegis can sit behind Cloudflare and pass its own blocks to Cloudflare's edge, so offending addresses are refused before they reach your internet line. This page covers the connection that has to exist first; Aegis prepares and stores it in this stage.

## What this stage does

Open **Cloudflare** in the dashboard. Aegis verifies a Cloudflare API token, stores it encrypted, records which applications take part and shows whether Cloudflare actually proxies each one. A block sent to Cloudflare for an application that is not proxied has no effect, so those applications are marked and cannot be chosen.

The connection is read-only at Cloudflare: checking the token lists zones, reads DNS records and probes the required permissions. It creates, changes or deletes nothing at Cloudflare. **Disconnect** removes only the stored token and application selection from Aegis; it makes no Cloudflare request. Sending blocks, the shared blocklist and allowlist, automatic attack blocks and the emergency switch are later changes.

## Create a token

Create a user API token in the Cloudflare dashboard with exactly these permissions, scoped to the zones Aegis should protect:

| Permission | Why Aegis needs it |
| --- | --- |
| Zone → Zone → Read | Find the zones that hold your applications. |
| Zone → DNS → Read | Tell whether an application hostname is proxied by Cloudflare. |
| Zone → Zone WAF → Edit | Write the block rule Aegis creates in each zone. |
| Account → Account Filter Lists → Edit | Create and maintain the Aegis blocklist. |

Open **Cloudflare → Create a Cloudflare API token** for the direct link to Cloudflare's token form. Aegis tests the token by calling each permission's read endpoint; a missing permission, an expired or disabled token and a token that reaches several accounts are explained on the page. The test cannot distinguish Read from Edit on a read-only probe, so create the token with Edit for the two Edit permissions.

Use a separate token for this connection. Your certificate DNS-01 token only has Zone Read and DNS Edit permissions and is never reused here.

## Choose applications

After the token passes, the page lists every application with its Cloudflare status:

- **Proxied by Cloudflare** — at least one application hostname resolves through a proxied DNS record in a zone this token can read. Only these applications can take part.
- **Not proxied · DNS only**, **no DNS record**, **not in a zone this token can manage**, **zone not active** or **DNS access denied** — blocks at Cloudflare would have no effect, so the checkbox is disabled and the server refuses the selection.

If an application has several hostnames, the page shows the overall state and warns when only some hostnames are proxied. An application can be enabled or paused; both appear in the list.

## Token storage and limits

The token is sealed with the external application key using AES-GCM and its key identifier, the same storage class as certificate DNS credentials. It is never returned by the API and no read view includes it. Key rotation re-seals it through the sealed-material registry. The stored token and the selected applications belong to this deployment and are not part of the configuration export bundle.

- The token must reach exactly one Cloudflare account and at most 500 zones. Scope the token to the account and zones Aegis protects.
- One connection holds at most 512 selected applications.
- A check is bounded to 15 seconds; each Cloudflare response is limited to 2 MiB and redirects are refused. Cloudflare rate limits and outages return a clear error instead of saving.
- Saving and disconnecting use a revision check; a stale save or disconnect returns 409.

## Management API and MCP

The same operations are available through the management API and MCP with the usual Configuration scope and audit entries; see [Cloudflare edge connection](management-api/31-cloudflare-edge.md). The test and writes do not require a rule-simulation receipt. Tighten-only agent keys cannot change the connection.
