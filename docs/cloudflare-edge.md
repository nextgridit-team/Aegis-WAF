# Cloudflare edge connection

Aegis can sit behind Cloudflare and pass its own blocks to Cloudflare's edge, so offending addresses are refused before they reach your internet line. Aegis keeps its own blocklist and allowlist for the chosen applications and mirrors them to Cloudflare.

## Connect Cloudflare

Open **Cloudflare** in the dashboard. Aegis verifies a Cloudflare API token, stores it encrypted, records which applications take part and shows whether Cloudflare actually proxies each one. A block sent to Cloudflare for an application that is not proxied has no effect, so those applications are marked and cannot be chosen.

Checking the token lists zones, reads DNS records and probes the required permissions without changing anything at Cloudflare. Saving the connection and choosing applications also changes nothing at Cloudflare until a blocklist is configured.

## Create a token

Open **Cloudflare** in the dashboard and follow **Create a Cloudflare API token**. The link opens Cloudflare's token form with the token name `Aegis` and the permissions Cloudflare's template link can carry already filled in; the required-permissions table on the page marks those rows **Pre-filled**. Add the permissions marked **Add by hand** yourself, and choose your account under Account Resources and only the zones Aegis should protect under Zone Resources, because the form starts on all accounts and all zones.

Create a user API token with exactly these permissions:

| Permission                            | Why Aegis needs it                                             | Token link  |
| ------------------------------------- | -------------------------------------------------------------- | ----------- |
| Zone → Zone → Read                    | Find the zones that hold your applications.                    | Pre-filled  |
| Zone → DNS → Read                     | Tell whether an application hostname is proxied by Cloudflare. | Pre-filled  |
| Zone → Zone WAF → Edit                | Write the block rule Aegis creates in each zone.               | Add by hand |
| Zone → Zone Settings → Edit           | Turn on Under Attack mode for a zone in an emergency.          | Pre-filled  |
| Account → Account Filter Lists → Edit | Create and maintain the Aegis blocklist.                       | Add by hand |

Aegis tests the token by calling each permission's read endpoint; a missing permission, an expired or disabled token and a token that reaches several accounts are explained on the page. The test cannot distinguish Read from Edit on a read-only probe, so create the token with Edit for the Edit permissions.

Use a separate token for this connection. Your certificate DNS-01 token only has Zone Read and DNS Edit permissions and is never reused here. An existing token needs Zone Settings Edit added before the connection test passes again and before the emergency switch can be used; the rest of the connection keeps working meanwhile.

### Why an API token and not Cloudflare sign-in

Cloudflare offers OAuth sign-in only as the authorization code flow for a client registered in Cloudflare with fixed return addresses. A self-hosted Aegis answers at its own address, so one registered client cannot return to every installation without a central service in the middle, and Aegis makes no outbound connection except to the services you configure. A client registered per installation would mean registering the exact return address, copying a client ID and secret and granting the scopes, which is no easier than one token. The connection therefore keeps the API token: create it from the pre-filled link and revoke it at Cloudflare whenever you like.

## Choose applications

After the token passes, the page lists every application with its Cloudflare status:

- **Proxied by Cloudflare** — at least one application hostname resolves through a proxied DNS record in a zone this token can read. Only these applications can take part.
- **Not proxied · DNS only**, **no DNS record**, **not in a zone this token can manage**, **zone not active** or **DNS access denied** — blocks at Cloudflare would have no effect, so the checkbox is disabled and the server refuses the selection.

If an application has several hostnames, the page shows the overall state and warns when only some hostnames are proxied. An application can be enabled or paused; both appear in the list.

## Shared blocklist and allowlist

Choose address groups in **Blocklist and allowlist** on the Cloudflare page. A blocked group is enforced by Aegis for the chosen applications and also sent to Cloudflare as entries in one IP list. An address on the allowlist wins over a block and is never sent to Cloudflare; it does not switch off Cloudflare's own protection for that address.

**Only these addresses may enter** is a separate choice with its own warning: when selected, the allowlist becomes the only set allowed in, and every other address is blocked by Aegis and at Cloudflare. It needs at least one allowlist group and can lock out visitors, so check the allowlist before enabling it.

**Preview changes** shows what will be added to and removed from the Cloudflare list before saving. Saving stores the selection, applies it at Aegis immediately and then updates the Cloudflare copy.

### What Aegis creates at Cloudflare

Aegis creates and owns one IP list (`aegis_blocklist`) in the account and one custom rule per selected zone with the reference `aegis_blocklist`. It never edits or deletes the owner's own lists and rules. If the account already has a filter list that Aegis did not create, the save reports it and changes nothing at Cloudflare.

The free plan has room for one list with 10000 entries and five custom rules. A selection that expands to more than 10000 entries is refused. A large blocked prefix is split around allowlist addresses so no allowlist address remains covered by a sent entry.

Cloudflare is the copy: Aegis holds the truth and repairs the copy when it differs, through **Save blocklist**, **Sync now**, and a periodic background repair that compares entries and rules. Aegis also blocks the selected entries itself, so blocking continues if Cloudflare cannot be reached; a sync failure is shown on the page and retried later.

**Disconnect** removes the stored token, application selection and blocklist settings from Aegis, and removes only the list and custom rules Aegis created at Cloudflare. If that cleanup fails the connection is kept so it can be retried.

## Automatic blocks during an attack

Aegis can also send its own automatic blocks to the same Cloudflare list while an attack is running. **Automatic blocks** on the Cloudflare page has three modes and is **off by default**:

- **Off** — nothing is recorded or sent; Aegis keeps refusing the blocked request itself.
- **Watch** — Aegis records what it would have sent and shows it in the list below the setting, and sends nothing to Cloudflare.
- **On** — active automatic entries are added to the Aegis list and removed again when their end time passes.

Only real refusals from **Block** mode are used: a per-client or per-endpoint flood block, a temporary block with source addresses, and the client-risk block tier. Observe-only matches, challenge tiers and the application-wide rate limit never create an automatic entry.

Every automatic entry has an end time: a temporary block ends with its own expiry, a client-risk block ends with its block duration and a flood block ends after ten minutes. At most 60 new entries are added per hour and 1000 are kept at once; an address already in the list is extended rather than counted again. Manual blocklist entries come first when the shared list has less room than the automatic entries need.

Automatic entries are filtered before they are stored. Aegis never sends private, loopback, link-local, multicast, special-purpose or Cloudflare addresses, the owner's own addresses, the application's trusted proxies and exemptions, policy allowlists, or any address on the shared allowlist. Nothing is recorded for an application unless its requests reach Aegis from a configured trusted proxy and resolve the visitor from the `CF-Connecting-IP` header, so a forged client address header cannot get someone else blocked, a request that reaches Aegis directly is not sent, and a deployment where Cloudflare is not a trusted proxy sends nothing.

**One address can be shared by many people, for example on a mobile network.** An automatic block at Cloudflare refuses everyone using that address until it ends. Review the list in watch mode first.

Switching the mode to Off removes the recorded automatic entries and removes them from the Cloudflare list; switching from On to Watch stops sending new automatic entries and takes the sent ones off the Cloudflare list. Disconnecting removes them with the connection. Cloudflare outages, rate limits or a full list leave the local entries in place and are shown on the page; a later sync or the periodic repair sends them once Cloudflare answers.

## Emergency switch: Under Attack mode

**Under Attack mode** on the Cloudflare page turns on Cloudflare's `under_attack` security level for one zone until an end time. **It affects the whole zone**: every application and API client on every hostname in that zone can be challenged or blocked until it ends, so use it only during an attack.

Choose the zone of an application taking part and a duration of 60 seconds to 24 hours. Aegis reads the zone's current security level, stores it as the earlier setting, switches the zone to Under Attack mode and restores that setting at the end time. **Restore now** turns it off early. Aegis keeps one switch per zone and allows at most 50 zones switched at once; turning it on again for a zone Aegis already switched replaces the end time and keeps the stored earlier setting.

If Cloudflare already has Under Attack mode on for the zone, Aegis refuses to switch it on because it does not know which setting to restore; turn it off at Cloudflare first. While a switch is active, Aegis repairs the zone back to Under Attack mode if the level is changed by hand at Cloudflare. At the end time it restores the stored level; if the level was changed by hand to a different setting before the restore ran, Aegis leaves that manual setting in place and only clears its switch. Turning on, restoring, disconnecting and the background repair run one at a time on the connection; a request that arrives while another is running returns 409 and can be tried again. A Cloudflare outage, rate limit or missing Zone Settings Edit permission is shown on the page and the stored switch stays so the background repair retries it. Disconnecting restores every active switch first and keeps the connection if that cleanup fails; it takes the same lock, so a disconnect that arrives while a switch operation is running returns 409 and can be tried again. Automatic use of Under Attack mode is not part of this feature.

## Token storage and limits

The token is sealed with the external application key using AES-GCM and its key identifier, the same storage class as certificate DNS credentials. It is never returned by the API and no read view includes it. Key rotation re-seals it through the sealed-material registry. The stored token, the selected applications and the blocklist state belong to this deployment and are not part of the configuration export bundle.

- The token must reach exactly one Cloudflare account and at most 500 zones. Scope the token to the account and zones Aegis protects.
- One connection holds at most 512 selected applications, 128 blocked address groups, 128 allowlist address groups and 10000 list entries.
- Automatic blocks keep at most 1000 active entries and add at most 60 new entries per hour; a manual selection plus active automatic entries never exceeds the 10000 list entries.
- Under Attack mode keeps one switch per zone, at most 50 zones switched at once; each switch ends in 60 seconds to 24 hours.
- A per-zone block rule covers at most 128 hostnames.
- A check is bounded to 15 seconds; a sync is bounded to 45 seconds; each Cloudflare response is limited to 2 MiB and redirects are refused. Cloudflare rate limits and outages return a clear error while Aegis keeps blocking locally.
- Saving and disconnecting use a revision check; a stale save or disconnect returns 409.

## Management API and MCP

The same operations are available through the management API and MCP with the usual Configuration scope and audit entries; see [Cloudflare edge connection](management-api/31-cloudflare-edge.md). The test, preview and writes do not require a rule-simulation receipt. Tighten-only agent keys cannot change the connection, the blocklist or the automatic block mode.
