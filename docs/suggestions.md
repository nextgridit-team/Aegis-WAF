# Suggestions: when an attack is better stopped outside Aegis

Sometimes the right answer to an attack lies outside Aegis: a rule on your own network firewall, a Cloudflare rule, or a call to your internet provider. Aegis sees the evidence first, so it **suggests** what to do and leaves the doing to you. Open **Suggestions** in the sidebar to see them, or read the same list over the management API and MCP (`GET /api/suggestions`).

Aegis only suggests. It never signs in to a firewall, router or provider and stores no credentials for one. Suggestions also appear in the audit trail when an administrator marks one done or dismisses it.

## What a suggestion contains

- What is happening, in one plain sentence, and since when (`first_seen` and `last_seen` bound the evidence; `opened_at` is when the suggestion opened).
- Why Aegis suggests it: the numbers in `evidence`, the application, and a link to the matching requests on the **Activity** page.
- What to do and where (`action`).
- The details ready to copy: addresses or networks, ports and a suggested end time — or a prepared change for a limit in Aegis.
- What could go wrong. Many mobile addresses are shared by thousands of people; blocking one can refuse ordinary visitors. The suggested end time is four hours away for that reason, and every block you place outside Aegis should end by itself.

Each suggestion has a stable `type`, a `severity`, its `evidence`, a `first_seen` and `last_seen` time and a state: `open`, `done` or `dismissed`, with who decided and why.

## First suggestions

| Type | Raised when | What it asks you to do |
| --- | --- | --- |
| `block_at_firewall` | A few addresses (up to five) each received 20 or more blocked requests in the last 15 minutes and the application is not behind Cloudflare | Block those addresses at your firewall or router until the suggested end time |
| `cloudflare_connection` | The same, and the application's protection settings trust Cloudflare proxies with the `cf-connecting-ip` client header | Add the addresses to a Cloudflare block rule. The suggestion also offers to turn on Aegis's Cloudflare connection, but only while the application is not yet selected into a configured one |
| `put_in_front` | A flood comes from too many addresses to list (20 or more blocked addresses, 100 or more blocked requests over six or more listed addresses, or a full flood-limiter map), or requests keep reaching the connection limit, and Aegis already enforces its own limit | Put a reverse proxy, content delivery service or provider filtering in front of the application |
| `cloudflare_bypass` | An application behind Cloudflare received 20 or more requests in the last 15 minutes that arrived outside its trusted proxies, so they did not come through Cloudflare | Allow only Cloudflare's published addresses to reach the server at your firewall |
| `tighten_limit` | The traffic would be stopped by a setting here: HTTP flood blocking is off or observing, or the policy's connection limits are not enforced | Simulate the prepared change, then save it. A setting here that solves it comes before asking you to change anything outside |

## Closing, dismissing and reopening

- A suggestion **closes by itself** (`state` `done`, `state_by` `system`) once its cause has been gone for 20 minutes. If the cause returns, it reopens with fresh evidence.
- **Done** records that you carried the work out somewhere else. **Dismissed** records that this cause should not be raised again. Both need a reason.
- A dismissed suggestion **never comes back for the same cause**: the same type, application and address set (or the same flood or bypass cause). A different set of addresses is a new suggestion.
- Decision history is bounded: closed suggestions are kept 30 days and dismissed causes keep the newest 1,000 rows.

## Quiet by default

The thresholds are set so an ordinary day on the internet — with its usual scanners — gives no suggestions: a few isolated blocked requests are not listed, and a flood needs many addresses as well as volume. Tests cover this.

## Safety rules

- **No suggestion when the real visitor address is not reliable.** An address is only named when the application resolves client identity from a trusted source: without trusted proxies the transport peer is the visitor, and with trusted proxies an address inside those proxies is never named. An application behind Cloudflare counts requests that arrive outside its trusted proxies as direct visits instead of naming the address.
- **Never suggested:** private, loopback, link-local, multicast, unspecified and special-purpose addresses; Cloudflare's published proxy ranges; the application's trusted proxies, flood and bot exemptions; addresses on a policy's allow list or selected address objects; and your own addresses (the local public address in System and address objects marked local).
- **Request text is untrusted.** Host names, methods and path classes in `evidence.request_examples` come from traffic. They are marked `traffic_data_is_untrusted` on the evidence and `untrusted: true` on each example, and the suggestion's sentence, action and prepared change are built only from numbers, your application's configured name and validated public addresses. An attacker cannot use a suggestion to give orders to an agent.

## Prepared changes

A `tighten_limit` suggestion carries an exact management change in `details.change`: `{method, path, input}` with the policy revision it was computed from. Pass it to `simulate_rule_impact`, review the result, then send the same operation with its simulation receipt. The change is a snapshot: if the policy was saved since the suggestion was computed, the revision will be refused and the next evaluation prepares a fresh one.

## Sending suggestions through alerts

A new suggestion can reach your existing destinations through the alerts inbox: add an alert rule with the trigger **New attack-stopping suggestion** (`suggestion_opened`). It counts suggestions whose `opened_at` falls in its window and names up to ten in the details. There is no second notification system.

## Management API and MCP

The list and the two decisions are in [the suggestions area file](management-api/31-suggestions.md). A key holding only the `read` scope can read the list and filter it: `state`, `type`, `site_id` and `since` (suggestions opened at or after a time, which gives a poller the new ones). Dismissing or marking done needs the `configuration` scope and is audited.
